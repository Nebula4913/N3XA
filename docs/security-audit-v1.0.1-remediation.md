# N3XA v1.0.1 — Independent Post-Remediation Security Audit Report

- **Audit Scope**: N3XA `release/v1.0.1` workspace (`/home/yash/yash personal/aaaaa1/n3xa`), evaluated after completion of Stage 1 Security Remediation & Detection Rule Engine Redesign.
- **Audit Mode**: Strictly **read-only** independent audit. Zero source files, dependencies, models, rules, thresholds, or test vectors were modified during or after inspection.
- **Host Environment Observed**: Linux (`x86_64`), Python `3.14.10` (`.venv`), `rustc 1.100.0`, `cargo 1.100.0`.
- **Baseline Reference**: [docs/security-audit-v1.0.1.md](security-audit-v1.0.1.md) (Findings `AUD-V101-001` through `AUD-V101-015`).
- **Date**: 2026-12-20

---

## 1. Executive Summary

Stage 1 remediation resolved all Critical and High findings from the prior v1.0.1 audit (`AUD-V101-001`, `AUD-V101-002`) as well as the Linux privileged PyO3 vector (`AUD-V101-003`), unauthenticated operational telemetry endpoints (`AUD-V101-004`), global login lockout DoS (`AUD-V101-005`), ledger hash-chain audit undercounting (`AUD-V101-007`), unpinned Python dependencies / Rust crate soundness advisories (`AUD-V101-008`), unbounded firewall blocklist storage (`AUD-V101-009`), admin session `.unwrap()` panics (`AUD-V101-010`), and proprietary transitive NVIDIA NCCL packaging (`AUD-V101-013`).

Hardcoded detection thresholds were consolidated into a schema-validated declarative TOML rule engine (`n3xa-core/rules/default_rules.toml`, `n3xa-core/src/rules.rs`, `n3xa-core/python/rule_engine.py`) with closed-set field/operator allowlists, zero arbitrary expression/code evaluation, protected infrastructure safety invariants, ML-DSA-65 signed updates, atomic snapshots, and explicit alert provenance (`triggeredRuleIds`, `detectionMethod`, `classificationState`, `recommendedResponse`, `responseExecuted`).

### Summary Tally

| Category | Count | Details |
| --- | ---: | --- |
| **Previous Findings (`AUD-V101-001..015`) Resolved** | **11** | `001`, `002`, `003`, `004`, `005`, `007`, `008`, `009`, `010`, `013`, `015` |
| **Previous Findings Partially Resolved** | **3** | `006` (Linux enforced; Windows NTFS ACL unimplemented), `011` (IPv6 ext + opaque marker added; TLS boundary remains), `012` (`n3xa_security.log` rotated; daemon/ledger logs remain append-only) |
| **Previous Findings Unresolved (Env/Platform)** | **1** | `014` (External scanners absent locally; Windows host runtime untested on Linux) |
| **New Findings — Critical / High** | **0** | None identified |
| **New Findings — Medium** | **1** | `AUD-V101R-001` (Standalone Python `RuleEngine.reload()` checks SHA-256 in `.sig.json` without running FIPS 204 ML-DSA-65 verification) |
| **New Findings — Low** | **2** | `AUD-V101R-002`, `AUD-V101R-003` |
| **New Findings — Informational** | **1** | `AUD-V101R-004` (Verified rule-engine security invariants) |

---

## 2. Verification Status of Previous Findings (`AUD-V101-001` through `AUD-V101-015`)

| Finding ID | Orig. Severity | New Status | Verification Evidence |
| --- | --- | --- | --- |
| **`AUD-V101-001`** | High | **RESOLVED** | Hardcoded `n3xa-dev-admin` and unsalted SHA-256 removed (`server.rs`, `auth.rs`). Replaced with `Argon2id` (`argon2 0.5.3`, OS CSPRNG salt) stored at `0600` (`n3xa_auth.json`), `validate_admin_auth_configured()` fail-closed startup check (`main.rs`), `./n3xa init` CSPRNG provisioning, `POST /api/admin/change-password`, `./n3xa admin set-password`, and `test_argon2id_lifecycle_and_no_default_password_aud_v101_001` + live E2E 401/200 verification. |
| **`AUD-V101-002`** | High | **RESOLVED** | Upgraded `jsonwebtoken` `9.3.1 -> 10.4.0` (`CVE-2026-25537` patched in `Cargo.lock`) with `default-features = false` and explicit HS256-only `ring` `CryptoProvider` (`auth.rs`), eliminating transitive `rsa 0.9`. Strictly validates `alg=HS256`, `iss="n3xa-core"`, `aud="n3xa-soc"`, `sub`, numeric `exp` (`leeway=0`), and active `AdminSessionManager` session. Verified by `test_string_exp_type_confusion_rejected_cve_2026_25537` & forged/expired tests. |
| **`AUD-V101-003`** | Medium | **RESOLVED** | `brain.rs:is_privileged_execution()` inspects `/proc/self/auxv` (`AT_SECURE`) and `/proc/self/status` (`Uid`/`Gid`/`CapPrm`/`CapEff`) with zero `unsafe` FFI; strips untrusted `N3XA_PYTHON_DIR`, `PYTHONPATH`, `PYTHONHOME`, `N3XA_VENV`, `VIRTUAL_ENV`, `PYO3_PYTHON`, `N3XA_MODEL_DIR`, `N3XA_ALLOW_FALLBACK`, and `N3XA_RULES_FILE`; removes CWD from `sys.path`; rejects world/group-writable (`go-w`) directories and foreign UID owners; `main.rs` refuses world-writable privileged binaries; `.venv` and `n3xa-core/python` tightened to `go-w`; `doctor` checks capability permissions; `test_world_writable_directory_rejected_aud_v101_003` passes. |
| **`AUD-V101-004`** | Medium | **RESOLVED** | `/api/stats`, `/api/alerts`, and `/api/rules/status` moved behind `require_auth` (`admin`/`viewer` role check) in `server.rs`. Public routes strictly limited to `/`, `/api/health` (minimal `{status, version}`), and `/api/auth/login`. `n3xa-dashboard.html` gates polling on `jwtToken`, sends `Bearer` header, and clears DOM state on logout/401. Stale `/ws` doc references removed. Verified by `test_telemetry_endpoints_require_auth_aud_v101_004` and live E2E HTTP 401/200 checks. |
| **`AUD-V101-005`** | Medium | **RESOLVED** | Replaced global `VecDeque` limiter with per-source-IP bounded `LoginRateLimiter` (`10` failures / `60s`, `MAX_IPS = 4,096` with TTL pruning and oldest eviction) via `ConnectInfo<SocketAddr>`, clearing source bucket on successful auth (`server.rs`). Does not lock out legitimate peers under single-source floods. Verified by `test_login_rate_limiter_per_ip_bounded_and_concurrent_aud_v101_005`. |
| **`AUD-V101-006`** | Medium | **PARTIALLY RESOLVED** | Production default (`N3XA_ENV` defaults to `"production"`) now refuses unencrypted ML-DSA-65 private keys unless `N3XA_KEY_PASSPHRASE >= 12` chars (AES-256-GCM + PBKDF2 600k) or explicit `N3XA_ALLOW_UNENCRYPTED_KEYS=true`, and `check_secret_file_permissions()` fails closed (`!= 0600`) in all modes on Unix (`test_production_rejects_unencrypted_key_without_explicit_opt_in_aud_v101_006`, `test_permissive_secret_file_fails_closed_aud_v101_006`, live E2E `.sec.enc` `0600` pass). Remains **Partially Resolved** because Windows NTFS DACL enforcement (`#[cfg(not(unix))]` in `ledger.rs`/`auth.rs`) is still omitted and untested on Windows. |
| **`AUD-V101-007`** | Medium | **RESOLVED** | `sanitize_ledger_field` bounded at 1024 chars; `reconstruct_chain_head` iteratively expands tail seek (`16KB -> 64KB -> 256KB -> full`); `audit_full_chain` decrements `valid_entries` and increments `tampered_entries` on re-signed hash-chain breaks (`ledger.rs:1302`). Verified by `test_re_signed_chain_break_counts_tampered_aud_v101_007`. |
| **`AUD-V101-008`** | Medium | **RESOLVED** | Upgraded `tokio` `1.52.3 -> 1.54.2` (`RUSTSEC-2026-0386` fixed), `pyo3` `0.27.2 -> 0.29.3` (`RUSTSEC-2026-0177` fixed), generated pinned `requirements.lock` (11 exact Linux CPU wheels), and retained `pqcrypto-dilithium 0.5.0` isolated under opt-out feature `legacy-dilithium3` (verified `--no-default-features`: 70/70 tests pass). |
| **`AUD-V101-009`** | Low | **RESOLVED** | Added `BLOCKLIST_DISK_LOCK` mutex and atomic `.tmp` + rename capped at `10,000` entries in `bio_isolation.rs`; capped in-memory `SharedState.blocked_ips` at `10,000` in `server.rs`/`main.rs`; added configurable `N3XA_BLOCKLIST_TTL_SECS` timeout sets for Linux `nftables`. |
| **`AUD-V101-010`** | Low | **RESOLVED** | Replaced `.unwrap()` panics in `AdminSessionManager` (`now_secs()` -> `.unwrap_or_default()`, eviction sort -> `.total_cmp`); verified by `test_session_eviction_handles_nan_timestamp_without_panic`. |
| **`AUD-V101-011`** | Low | **PARTIALLY RESOLVED** | Added bounded 8-hop IPv6 extension-header walker `walk_ipv6_ext_headers` (`capture.rs`, `test_parse_ipv6_with_extension_headers`) and explicit `INSUFFICIENT_EVIDENCE` marking (`PROT-TLS-OPAQUE-L7-006`) for uninspected web flows. Encrypted HTTPS L7 payloads remain opaque by design without TLS termination/WAF (`docs/limitations.md`), and 5-feature ML generalization remains bounded until v2.0. |
| **`AUD-V101-012`** | Low | **PARTIALLY RESOLVED** | `append_to_security_log` (`main.rs`) now enforces 10 MiB rotation (`.1`/`.2`) with `0o640` permissions and control-character sanitization. `n3xa_daemon.log` (`n3xa_cli.py`) and hash-chained `ledger.log` still grow via append without automated rotation/archiving. |
| **`AUD-V101-013`** | Low | **RESOLVED** | Replaced `xgboost` with `xgboost-cpu==3.4.1` (`Apache-2.0`) on Linux in `requirements.txt`, `pyproject.toml`, `requirements.lock`, and `.venv`; uninstalled `nvidia-nccl-cu13`. Verified all 11 installed `.venv` distributions carry permissive OSI licenses. |
| **`AUD-V101-014`** | Info | **UNRESOLVED** | External vulnerability/SAST binaries (`cargo-audit`, `cargo-deny`, `pip-audit`, `osv-scanner`, `semgrep`, `bandit`, `gitleaks`) remain unavailable in this sandboxed Linux environment, and Windows runtime paths remain untested on a live Windows host. |
| **`AUD-V101-015`** | Info | **RESOLVED** | All prior positive security controls verified intact (zero `unsafe` Rust code, pickle-free JSON models with SHA-256 checks, `IpAddr`-validated firewall commands, protected infrastructure allowlists, FIPS 204 `ML-DSA-65` context separation, XSS escaping). |

---

## 3. New & Residual Findings (Stage 2 Discovery)

### `AUD-V101R-001` [MEDIUM] — Python Standalone `RuleEngine.reload()` Does Not Verify Cryptographic `ML-DSA-65` `.sig.json` Signatures
- **Affected Component**: Python Declarative Rule Engine (`n3xa-core/python/rule_engine.py:309-321`)
- **Description**: In Rust (`n3xa-core/src/rules.rs:584-610`), any custom ruleset whose SHA-256 differs from `DEFAULT_RULES_SHA256` must present a `.sig.json` bundle verified cryptographically via `MerkleTreeLedger::verify_bytes_with_keystore` (`ML-DSA-65`). In contrast, `RuleEngine.reload()` in Python verifies only that `sig_meta["ruleset_sha256"] == digest`, without validating the asymmetric ML-DSA-65 signature itself.
- **Evidence**: `n3xa-core/python/rule_engine.py:312-322` (`if sig_meta.get("ruleset_sha256", "").lower() != digest:`)
- **Preconditions**: Mitigated in production execution via the compiled Rust `n3xa` binary (`main.rs` calls Rust `CompiledRuleSet::load_verified` at startup, `/api/rules/reload` verifies via Rust before triggering Python reload, and privileged runs strip `N3XA_RULES_FILE`). Exploitable only if an attacker already has local write access to `n3xa-core/rules/` or runs standalone Python tests/scripts directly.
- **Security Impact**: Modification of non-protected rule thresholds when executing `brain.py`/`rule_engine.py` standalone without Rust signature verification (protected safety IDs and schema restrictions remain enforced).
- **Exploitability Assessment**: **Low-to-Medium** (requires local disk write permission or non-binary standalone Python invocation).
- **Recommended Remediation**: Expose `verify_ruleset_file(path, ledger_path)` from `n3xa_core` PyO3 module and call it inside Python `RuleEngine.reload()` when `digest != EXPECTED_DEFAULT_RULES_SHA256`, or verify signature in Rust prior to passing validated config JSON directly into Python.
- **Verification Status**: Open (documented for next reviewed patch; not modified during read-only audit).

### `AUD-V101R-002` [LOW] — Active Admin Sessions Not Revoked on Password Change & Reverse-Proxy Rate-Limiter / TLS Exposure Boundary
- **Affected Component**: HTTP Server & Auth Session Handling (`n3xa-core/src/server.rs:265-305, 740-835`)
- **Description**:
  1. `POST /api/admin/change-password` updates `n3xa_auth.json` and appends an audit ledger entry, but leaves pre-existing sessions active in `AdminSessionManager` until JWT expiry (`3600s`) or explicit `/api/admin/logout`.
  2. Axum binds plain HTTP (`127.0.0.1:5000`); if configured onto a public network interface (`N3XA_HOST=0.0.0.0`) without a TLS reverse proxy, login credentials and Bearer tokens traverse plaintext HTTP. Furthermore, intentionally ignoring spoofable `X-Forwarded-For` headers means deployments behind a local loopback proxy aggregate all remote login attempts into the `127.0.0.1` rate-limiter bucket.
- **Evidence**: `n3xa-core/src/server.rs:297-305, 741-754, 801-835`
- **Preconditions**: Compromised pre-rotation JWT session window or non-loopback HTTP deployment without TLS proxy.
- **Security Impact**: Post-rotation valid token reuse until expiry; credential exposure if misconfigured without TLS on untrusted networks.
- **Exploitability Assessment**: **Low** (loopback default binding mitigates network capture; short 1-hour session window).
- **Recommended Remediation**: Track credential `rotation_count` epoch inside JWT claims or purge other active sessions on `POST /api/admin/change-password`, and require TLS proxy configuration checks/warnings whenever `N3XA_HOST != 127.0.0.1`.
- **Verification Status**: Open (documented for next reviewed patch).

### `AUD-V101R-003` [LOW] — Unbounded Daemon Log (`n3xa_daemon.log`) & Missing `O_NOFOLLOW` on Runtime Append Files
- **Affected Component**: CLI Daemon Launcher & Runtime Logging (`n3xa_cli.py`, `n3xa-core/src/main.rs`)
- **Description**: While `n3xa_security.log` now rotates at 10 MiB (`0o640`) and `auth.rs`/`ledger.rs` use restricted atomic file creation, background `n3xa start -d` writes stdout/stderr continuously to `n3xa_daemon.log` (`0o600`) without rotation, and runtime appends (`n3xa_security.log`, `alerts_history.json`) do not specify `O_NOFOLLOW` against same-user symlink swaps inside a shared working directory.
- **Evidence**: `n3xa_cli.py:553` (`DAEMON_LOG_FILE`), `n3xa-core/src/main.rs:58-65`
- **Preconditions**: Same-UID local tampering or long-running noisy daemon execution without external log rotation.
- **Security Impact**: Disk consumption (`n3xa_daemon.log`) or arbitrary same-user file overwrite if working directory is untrusted.
- **Exploitability Assessment**: **Low**.
- **Recommended Remediation**: Run N3XA under a dedicated service directory (`0750`, owned by `n3xa` service user), add `O_NOFOLLOW` via `OpenOptionsExt::custom_flags` on Unix logs, and document `logrotate` / periodic restart for `n3xa_daemon.log`.
- **Verification Status**: Open.

### `AUD-V101R-004` [INFORMATIONAL] — Detection Rule-Engine Security Invariants Verified
- **Affected Component**: `n3xa-core/src/rules.rs`, `n3xa-core/python/rule_engine.py`, `n3xa-core/rules/default_rules.toml`, `n3xa-core/src/flow.rs`
- **Observations**:
  - **Parser & Expression Safety**: Closed-enum `RuleField` (42 telemetry/ML fields) and `ConditionOp` (`gt`, `gte`, `lt`, `lte`, `eq`, `ne`, `in`, `between`) with `#[serde(deny_unknown_fields)]` and stdlib `tomllib` completely eliminate dynamic code evaluation or shell execution.
  - **Resource Exhaustion Protections**: `MAX_RULES_HARD_CAP = 512`, `MAX_PATTERNS_PER_LIST = 64`, bounded L7 payload buffer (`64..4096`, default `512` bytes), bounded `1..64` `in`-list length, finite `NaN`/`Inf` rejection, wait-free `Arc` read snapshots (`RuleEngineHandle`).
  - **Protected Safety Controls**: `MANDATORY_PROTECTED_IDS` (`SAFE-INFRA-LOOPBACK-001`, `SAFE-INFRA-LINKLOCAL-002`, `SAFE-INFRA-GATEWAY-003`, `SAFE-INFRA-DNS-CUSTOM-004`, `ML-SAFEGUARD-DOWNSTREAM-004`) cannot be disabled, deleted, unprotected, or re-classified; compiled `is_protected_infrastructure()` additionally blocks firewall isolation regardless of ruleset content.
  - **API Reload Boundary**: `POST /api/rules/reload` requires authenticated `admin` role and active session, takes zero caller file-path parameters, and leaves the active snapshot untouched if schema validation or ML-DSA-65 verification fails.

---

## 4. Dependency, CVE & Static Security Audit

### Rust Crate Audit (`n3xa-core/Cargo.lock`, 178 resolved crates)
- **Fixed Prior Advisories**:
  - `jsonwebtoken`: Upgraded `9.3.1 -> 10.4.0` (`CVE-2026-25537` resolved). `rsa` (`0.9.10` / `RUSTSEC-2023-0071`) completely eliminated from dependency tree (`default-features = false`).
  - `tokio`: Upgraded `1.52.3 -> 1.54.2` (`RUSTSEC-2026-0386` resolved).
  - `pyo3`: Upgraded `0.27.2 -> 0.29.3` (`RUSTSEC-2026-0177` resolved).
- **Verified Cryptographic & Core Dependencies**:
  - `fips204 0.5.1` (`RUSTSEC-2026-0682` patched), `ring 0.17.14` (`RUSTSEC-2025-0009` patched), `argon2 0.5.3`, `password-hash 0.5.0`, `rand_core 0.6.4`, `zeroize 1.8.2`, `axum 0.7.9`, `hyper 1.10.0`, `bytes 1.11.1`, `toml 0.8.23`.
  - `pqcrypto-dilithium 0.5.0`: Retained only behind default feature `legacy-dilithium3` for historical read-only v1.0.0 signature verification; confirmed removable cleanly via `--no-default-features` (`70/70` tests pass).

### Python Environment Audit (`requirements.lock`, 11 distributions)
- All 11 packages (`cloudpickle==3.1.3`, `joblib==1.6.0`, `narwhals==2.31.0`, `numpy==2.5.5`, `pandas==3.1.2`, `python-dateutil==4.0.0`, `scikit-learn==1.10.0`, `scipy==1.18.1`, `threadpoolctl==3.8.0`, `tzdata==2026.6`, `xgboost-cpu==3.4.1`) are pinned in `requirements.lock` and verified free of `nvidia-nccl-cu13` (`LicenseRef-NVIDIA-Proprietary`).
- Notice: `scipy 1.18.1` wheel bundles `libquadmath` (`LGPL-2.1-or-later`) / GCC runtime notices alongside primary `BSD-3-Clause`; all direct and core packages remain open-source compliant.

### Static Analysis Results
- **Rust `cargo clippy --all-targets --offline -- -D warnings`**: **0 warnings, 0 errors**.
- **`unsafe` scan**: **0 occurrences** across `n3xa-core/src/`.
- **Non-test `.unwrap()` / `.expect()` scan**: **1 occurrence** (`n3xa-core/src/ledger.rs:389` `NonZeroU32::new(iterations.max(100_000)).unwrap()`, mathematically guaranteed non-zero).
- **Python dynamic execution scan**: **0 occurrences** of `eval(`, `exec(`, `shell=True`, `yaml.load`, or untrusted `pickle.loads` in production execution paths (`n3xa_v101_*.json` uses pickle-free JSON).
- **Hardcoded secrets / default password scan**: **0 active defaults** (`n3xa-dev-admin` appears only in comments and negative blocklist/unit-test assertions).

---

## 5. ML, Cryptographic & Verification Test Evidence

Executed cleanly in Stage 1 validation immediately prior to read-only Stage 2 inspection:

- **Model & Ruleset Checksums (`sha256sum`)**: All 6 model artifacts (`n3xa_v101_*.json`, `n3xa_live_*.pkl`) and `n3xa-core/rules/default_rules.toml` (`0460235fa050e51303db1b43d00214f7a0a1ddee88cf8ebf64c6645278fc2336`) verified `OK`.
- **Rust Test Suites**:
  - `cargo test --lib --offline`: **71 passed, 0 failed** (including JWT `CVE-2026-25537` regression, Argon2id lifecycle, privileged dir permission rejection, auth endpoint 401/403 tests, bounded per-IP rate limiting, rule safety/tamper/rollback/explainability, encrypted keystore fail-closed, chain break audit accounting, IPv6 extension headers, custom HTTP patterns, `NaN` eviction).
  - `cargo test --lib --no-default-features --offline`: **70 passed, 0 failed** (verifying legacy-Dilithium-free builds).
  - `cargo build --release --offline`: Built cleanly.
- **Python Test Suites (`unittest discover`)**: **54 passed, 0 failed** (behavioral tracker, feature pipeline, robustness, rule-engine validation/verdicts/concurrency, independent 240-flow eval: **99.09% precision, 90.83% recall, 94.78% F1, 0.83% FPR**).
- **Unmodified 62-Vector Baseline (`test_detection_suite.py`)**: **55/62 passed** (**100.00% precision, 81.58% recall, 89.86% F1, TP=31, FP=0, TN=24, FN=7, 0.48 MB peak traced memory**).
- **Live E2E Binary & CLI Verification**: Verified clean-state `./n3xa init` (`0600` `.env` & `n3xa_auth.json`), fail-closed startup without admin creds or `N3XA_KEY_PASSPHRASE`, `./n3xa doctor`, release daemon `start/restart/stop`, `401` rejection on unauthenticated `/api/stats`, `/api/alerts`, `/api/rules/status`, `/api/ledger/recent`, `403` refusal on `127.0.0.1` quarantine, live `/api/rules/reload`, `/api/admin/change-password`, `ML-DSA-65` `.sec.enc` `0600` rotation & ledger verification, and verified `./n3xa rules {validate,sign,apply,rollback}`.

---

## 6. Tools Executed, Limitations & Untested Components

| Item | Status / Version | Scope & Limitations |
| --- | --- | --- |
| `rustc` / `cargo` / `clippy` | `1.100.0` | Compiled & linted all targets (`-D warnings`), offline cached crates inspected in `Cargo.lock`. |
| Python runtime & tests | `3.14.10` (`.venv`) | `unittest`, `test_detection_suite.py`, `tomllib` & `importlib.metadata` checks. |
| `cargo-audit`, `cargo-deny`, `pip-audit`, `osv-scanner` | **Not Installed** | Automated CVE/RustSec DB matching did not execute; primary crates and packages audited manually. Run in CI before tagging. |
| `semgrep`, `bandit`, `gitleaks` | **Not Installed** | Static security scanning relied on `clippy`, regex scans, and manual review. |
| Windows host execution | **Not Tested** | `n3xa.bat`, Npcap SDK linking, and `netsh advfirewall` / Windows ACLs reviewed statically only on Linux host. |
| Kernel packet capture / `nftables` drops | **Simulated/Privilege-Gated** | Unprivileged sandbox prevented live `CAP_NET_RAW` raw socket binding and real kernel `nft` table mutations; parser, allowlists, and unprivileged error paths tested directly. |

---

## 7. Final Release Recommendation

**Final Status**: **`RELEASE READY WITH DOCUMENTED LIMITATIONS`**

### Assessment Justification
1. All 15 previous findings from `docs/security-audit-v1.0.1.md` have been individually re-evaluated. Every Critical and High security issue (`AUD-V101-001`, `AUD-V101-002`) and all Medium Linux/API/crypto/runtime issues (`AUD-V101-003`, `004`, `005`, `007`, `008`) are **RESOLVED** with concrete code and regression test evidence.
2. Hardcoded detection rules have been redesigned into a schema-validated, `eval`-free declarative TOML engine preserving all 5 mandatory protected safety controls (`SAFE-INFRA-*`, `ML-SAFEGUARD-DOWNSTREAM-004`), ML-DSA-65 signed updates, rollback history, and explicit 4-state verdict explainability, while matching baseline accuracy (`100.00%` precision / `81.58%` recall) and achieving `99.09%` precision / `90.83%` recall on the 240-flow independent corpus.
3. Remaining limitations are transparent, bounded, and do not introduce Critical or High exploitable exposure on Linux deployments: standalone Python `.sig.json` signature parity (`AUD-V101R-001`), programmatic Windows NTFS DACL enforcement (`AUD-V101-006`) + untested Windows runtime (`AUD-V101-014`), CI scanner verification (`AUD-V101-014`), and TLS encrypted L7 opacity requiring a companion reverse-proxy WAF (`AUD-V101-011`).

**Next Review Recommendations (Prior to Next Patch / Release Tag)**:
1. Enforce `ML-DSA-65` signature verification via PyO3 inside standalone Python `RuleEngine.reload()` (`AUD-V101R-001`).
2. Run `cargo audit`, `pip-audit`, and `bandit` in connected CI plus smoke tests on Windows (`AUD-V101-014`).
3. Do not commit, create a Git tag, or push changes without explicit maintainer approval.
