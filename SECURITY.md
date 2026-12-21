# Security Policy

## Reporting Security Vulnerabilities

The N3XA project takes security seriously. We welcome reports from security researchers, developers, and users regarding potential security vulnerabilities in N3XA software, dependencies, or infrastructure.

### Reporting Procedure

**DO NOT file public GitHub issues for undisclosed security vulnerabilities.**

To report a vulnerability privately, please contact the security maintenance team:
- **Email**: `security@n3xa.org` (or create a private GitHub Security Advisory)
- **Encryption**: If sensitive information is included, encrypt your report using our release PGP public key.

### What to Include

Please provide sufficient technical detail to allow us to reproduce and validate the vulnerability:
1. **Component affected**: e.g., Rust Core network parser (`src/capture.rs`), Flow aggregator (`src/flow.rs`), Declarative rule engine (`src/rules.rs` / `python/rule_engine.py`), PyO3 Python ML bridge (`src/brain.rs` / `python/brain.py`), Zero-Trust Architecture scorer (`src/zta.rs`), Axum REST API (`src/server.rs`), Authentication (`src/auth.rs`), Biological Isolation firewall logic (`src/bio_isolation.rs`), or Post-Quantum Cryptographic ledger (`src/ledger.rs`).
2. **Steps to reproduce**: Minimal reproducible example, proof of concept (PoC) script, or controlled local packet capture (`.pcap`).
3. **Observed vs. Expected behavior**: What occurred, and what should have occurred under proper security guarantees.
4. **Impact assessment**: Potential consequence (e.g., Denial of Service, Remote Code Execution, Privilege Escalation, False Negative bypass).
5. **Mitigation ideas**: (Optional) Suggested remediation patches.

### Response Commitment

We are committed to coordinated vulnerability disclosure:
- **Initial Response**: Within 48 hours of report receipt.
- **Triage & Validation**: Within 5 business days.
- **Remediation & Patch**: Timeline agreed upon based on severity (typically 14–30 days).
- **Public Disclosure**: Once a patch is released, coordinated disclosure will follow with full credit attributed to the finder.

---

## Supported Versions

Only the latest release receives active security updates:

| Version | Supported          |
| ------- | ------------------ |
| 1.0.1   | :white_check_mark: |
| 1.0.0   | Upgrade to 1.0.1   |
| < 1.0   | :x:                |

---

## Security Model & Operational Assumptions

### 1. Cryptographic Authentication, Session Revocation & TLS Exposure Control
- **Protected Telemetry & Admin Routes**: `/api/stats`, `/api/alerts`, and `/api/rules/status` require a valid authenticated JWT (`admin` or `viewer` role); privileged endpoints (`/api/admin/*`, `/api/rules/reload`, `/api/quarantine`, `/api/unblock`, `/api/break-glass`, `/api/mode`, `/api/ledger/recent`) strictly require role `admin`. Only `/`, `/api/health` (minimal version/status), and `/api/auth/login` are public.
- **Argon2id Credentials & Immediate Session Generation Revocation**: Hardcoded `n3xa-dev-admin` credentials are completely removed. `./n3xa init` generates a CSPRNG initial password hashed with Argon2id into `n3xa_auth.json` (`0600` Unix / protected owner-only DACL on Windows), and startup fails closed if credentials are unconfigured. `AdminCredentialRecord` tracks a monotonic `session_generation` persisted on disk and embedded into `Claims.auth_gen`. Rotating the password (`POST /api/admin/change-password` or `./n3xa admin set-password`) atomically increments `session_generation`, clears all active sessions under mutex serialization (`AUTH_STORE_LOCK`), and persists revocation immediately across daemon restarts.
- **JWT Verification (`jsonwebtoken 10.4.0`, CVE-2026-25537 patched)**: Backed by a custom HS256-only `ring` `CryptoProvider` (avoiding `rsa 0.9` / `RUSTSEC-2023-0071`), enforcing `iss = "n3xa-core"`, `aud = "n3xa-soc"`, strict numeric `exp` (`leeway = 0`), `sub`, `auth_gen`, and active `AdminSessionManager` state.
- **Mandatory TLS for Non-Loopback & Production Exposure**: Binding any non-loopback address without valid `N3XA_TLS_CERT` and `N3XA_TLS_KEY` (`rustls` + `tokio-rustls` + `ring`) fails closed in all modes. `N3XA_ENV=production` also requires TLS on loopback unless `N3XA_ALLOW_LOOPBACK_HTTP=true` is explicitly configured (for local TLS-terminating reverse proxies). `N3XA_TLS_KEY` permissions are validated fail-closed (`0600` / protected DACL).
- **Reverse-Proxy Header Anti-Spoofing & Scoped Per-IP Rate Limiting**: `X-Forwarded-For` and `X-Real-IP` headers are completely ignored unless the TCP peer IP is listed in `N3XA_TRUSTED_PROXIES` (in which case XFF is evaluated right-to-left skipping trusted proxy hops). `/api/auth/login` limits failed attempts per resolved client IP (`10 / 60s`, bounded at `4,096` tracked IPs).
- **Local Binding by Default**: Axum binds `127.0.0.1:5000` unless explicitly overridden via `N3XA_HOST` / `N3XA_PORT` or `N3XA_BIND_ADDR`.

### 2. Post-Quantum Forensic Ledger, Platform ACLs & Authenticated Archival
- **NIST FIPS 204 `ML-DSA-65`**: Active records in `ledger.log` are SHA-256 hash-chained and signed using `fips204::ml_dsa_65` (`context = b"N3XA-LEDGER-v1.0.1"`), with both `ALG` and `KID` covered inside the signed payload.
- **Legacy `Dilithium3` Compatibility**: Historical v1.0.0 signatures (`pqcrypto-dilithium`) remain verifiable read-only under `legacy-dilithium3` with `default-features = false, features = ["std"]` (disabling the buggy `avx2` path in `RUSTSEC-2026-0593`).
- **Secure Production Storage & Cross-Platform ACLs**: Production mode requires `N3XA_KEY_PASSPHRASE` (`>= 12` chars, `PBKDF2-HMAC-SHA256` 600k rounds + `AES-256-GCM`) unless `N3XA_ALLOW_UNENCRYPTED_KEYS=true` is explicitly configured. On Unix, keys and manifests enforce `0700`/`0600` and fail closed on looser permissions or symlink targets (`O_NOFOLLOW`). On Windows, `security_acl.rs` applies and readback-verifies protected DACLs (`D:P`, inheritance disabled, granting access strictly to `SYSTEM`, `Administrators`, and the current user SID); note Windows runtime execution was unavailable during Linux validation. See [docs/key-management.md](docs/key-management.md).
- **Crash Resilience, Tamper Detection & Authenticated Segment Archival**: Entries write under `LEDGER_DISK_LOCK` via `O_NOFOLLOW` + `File::sync_all()`. When `N3XA_LEDGER_MAX_BYTES` or `./n3xa ledger archive` triggers archival, the active segment receives a hash-chained `LEDGER_ARCHIVE_SEAL` entry, moves to `ledger_archives/`, receives a detached `ML-DSA-65` `.manifest.json` (`context = b"N3XA-ARCHIVE-v1.0.1"`), and opens a new active ledger anchored by `LEDGER_ARCHIVE_CHECKPOINT`. `./n3xa ledger verify --all-archives` validates every archive manifest, segment SHA-256, and cross-segment hash continuity.

### 3. Declarative Rule Engine & Privilege Hardening
- **Safe Declarative Schema**: `n3xa-core/rules/default_rules.toml` uses closed enumerations (`RuleField`, `ConditionOp`) and forbids arbitrary expressions or code execution. Both Rust (`src/rules.rs`) and standalone Python (`python/rule_engine.py` delegating to native `n3xa_core::verify_signed_ruleset_py`) enforce SHA-256 release verification or genuine `ML-DSA-65` `.sig.json` verification over canonical UTF-8 LF bytes (`context = b"N3XA-RULE-v1.0.1"`, validating `format`, `ruleset_id`, `ruleset_version`, `ruleset_sha256`, `kid`, `algorithm`, `context`, and `signed_at_ms`). SHA-256 metadata alone is never trusted, and `N3XA_REQUIRE_SIGNED_RULES=true` blocks hash-only fallback. Mandatory safety controls (`SAFE-INFRA-*`, `ML-SAFEGUARD-DOWNSTREAM-004`) cannot be disabled or weakened.
- **Privileged Runtime Isolation**: Under `AT_SECURE`, SUID/SGID, or Linux `CAP_NET_RAW`/`CAP_NET_ADMIN` execution, `n3xa` strips `N3XA_PYTHON_DIR`, `PYTHONPATH`, `PYTHONHOME`, `N3XA_RULES_FILE`, removes CWD from `sys.path`, and refuses group/world-writable Python directories. When `N3XA_IPS_MODE=true`, blocklists use bounded `10,000`-entry storage and configurable `nftables` set TTLs (`N3XA_BLOCKLIST_TTL_SECS`), strictly protecting loopback, link-local, gateway, DNS, and host IPs.

### 4. Machine Learning, Runtime & Safe Bounded Logging
- **Model Integrity**: N3XA v1.0.1 verifies SHA-256 checksums of pickle-free JSON models (`n3xa_v101_xgb_model.json`, `n3xa_v101_if_model.json`, `n3xa_v101_labels.json`) before loading and fails closed on checksum mismatch or missing Python ML dependencies.
- **Resource Bounds & Symlink-Safe Logging**: Active flows capped at `50,000` (`flow.rs`), per-source behavioral tracker capped at `1,000` IPs / `300s` TTL (`brain.py`), alerts history capped at `1,000` records written atomically via `O_NOFOLLOW` + mutex (`server.rs`), `n3xa_security.log` and `n3xa_daemon.log` bounded and rotated under mutex + `O_NOFOLLOW` + parent-dir ownership/permission validation (`safe_log.rs` / `n3xa_cli.py`), and firewall blocklist storage capped at `10,000` entries (`bio_isolation.rs`).
- **Encrypted L7 Limitation**: Cleartext HTTP payloads are inspected up to `max_payload_inspect_bytes` (default 512B) for SQLi/XSS/incomplete headers; opaque web flows trigger `INSUFFICIENT_EVIDENCE` (monitoring only) and require a complementary reverse-proxy WAF. See [docs/limitations.md](docs/limitations.md).
