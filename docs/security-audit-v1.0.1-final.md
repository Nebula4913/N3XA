# N3XA v1.0.1 — Final Independent Security Audit Report

- **Audit Scope**: Frozen N3XA `release/v1.0.1` workspace (`/home/yash/yash personal/aaaaa1/n3xa`, parent commit `8659bb90ac42b9b73c5619566a1e5eebb670b14d`).
- **Audit Independence**: Conducted **strictly read-only** after Stage 1 code/dependency freeze. Zero source files, dependencies, models, rules, thresholds, or test vectors were altered during audit inspection; newly discovered findings (`AUD-V101F-001`..`003`) are reported for future review rather than patched silently.
- **Host Platform Tested**: Linux `x86_64`, Python `3.14.10`, `rustc` / `cargo 1.100.0`.
- **Audit Date**: 2026-12-21

---

## 1. Executive Summary & Audit Findings Tally

The Linux audit verified remediation of the identified Critical and High vulnerabilities and the actionable Medium findings within the tested scope. The final tally below preserves the remaining statuses: two earlier findings are partially resolved (`AUD-V101-006`, `AUD-V101-014`) and one Low finding is an accepted risk (`AUD-V101-011`).
- Python standalone `RuleEngine.reload()` now performs genuine asymmetric FIPS 204 `ML-DSA-65` signature verification via native Rust `n3xa_core` (`AUD-V101R-001` resolved).
- Administrative password rotation immediately invalidates all active sessions via persistent monotonic `session_generation` counters (`AUD-V101R-002` resolved).
- Direct non-loopback HTTP exposure fails closed unconditionally and production loopback HTTP requires explicit `N3XA_ALLOW_LOOPBACK_HTTP=true`; `X-Forwarded-For`/`X-Real-IP` spoofing is rejected outside `N3XA_TRUSTED_PROXIES` (`AUD-V101R-002` resolved).
- Bounded mutex-serialized rotation with `O_NOFOLLOW` protects runtime/daemon logs alongside cryptographically sealed `ML-DSA-65` ledger segment archives (`AUD-V101R-003` resolved).
- All 7 security scanners completed against the frozen tree. The actionable `serde_json` vulnerabilities (`RUSTSEC-2026-0649/0650/0659`) and unmaintained `rustls-pemfile` (`RUSTSEC-2025-0134`) were eliminated. The remaining `pqcrypto-dilithium` advisory (`RUSTSEC-2026-0593`) is mitigated by disabling its `avx2` feature; other upstream maintenance notices and scanner findings are documented below.

### Final Tally
| Category | Count | Details |
| --- | ---: | --- |
| **Previous Findings (`AUD-V101-001..015`) Resolved** | **12** | `001`, `002`, `003`, `004`, `005`, `007`, `008`, `009`, `010`, `012`, `013`, `015` (plus `006`, `014` partially resolved and `011` accepted risk) |
| **Remediation Findings (`AUD-V101R-001..004`) Resolved** | **4 / 4** | All resolved (`001`, `002`, `003`, `004`) |
| **New Findings Discovered — Critical / High / Medium** | **0** | None identified |
| **New Findings Discovered — Low** | **3** | `AUD-V101F-001`, `AUD-V101F-002`, `AUD-V101F-003` |

---

## 2. Verification Status of All Previous Findings

| Finding ID | Orig. Severity | Status | Evidence Verified on Frozen Codebase |
| --- | --- | --- | --- |
| `AUD-V101-001` | High | **RESOLVED** | Zero default passwords; CSPRNG initial password hashed with `Argon2id` (`auth.rs`), startup fails closed (`main.rs`). |
| `AUD-V101-002` | High | **RESOLVED** | `jsonwebtoken 10.4.0` (`ring` HS256-only provider, `CVE-2026-25537` patched); strict claims + `auth_gen` checks verified by `auth::tests`. |
| `AUD-V101-003` | Medium | **RESOLVED** | `AT_SECURE` / capability stripping + CWD/`go-w` validation in `brain.rs`, verified by `test_world_writable_directory_rejected_aud_v101_003`. |
| `AUD-V101-004` | Medium | **RESOLVED** | Telemetry endpoints behind `require_auth`; verified by `test_telemetry_endpoints_require_auth_aud_v101_004`. |
| `AUD-V101-005` | Medium | **RESOLVED** | Per-IP `LoginRateLimiter` (`10/60s`, `MAX_IPS = 4,096`) isolated from proxy spoofing; verified by `server::tests`. |
| `AUD-V101-006` | Medium | **PARTIALLY RESOLVED** | Production AES-256-GCM + Unix `0600` enforced (`ledger::tests`). Windows protected DACL (`D:P`, inheritance removed, owner readback verification via `GetNamedSecurityInfoW`) implemented in `security_acl.rs` & SDDL unit-tested, but live Windows runtime execution unverified on Linux (`AUD-V101F-002`). |
| `AUD-V101-007` | Medium | **RESOLVED** | Full hash-chain + signature accounting verified by `test_re_signed_chain_break_counts_tampered_aud_v101_007`. |
| `AUD-V101-008` | Medium | **RESOLVED** | `tokio 1.54.2`, `pyo3 0.29.3`, `serde_json 1.0.157`, `pin-project-lite 0.2.19`, `spin 0.9.9`, `rustls-pemfile` removed; pinned `requirements.lock` clean in `pip-audit`. |
| `AUD-V101-009` | Low | **RESOLVED** | Bounded `10,000` blocklist entries + `nftables` TTL + atomic disk persistence. |
| `AUD-V101-010` | Low | **RESOLVED** | `NaN`-safe `AdminSessionManager` eviction via `.total_cmp`. |
| `AUD-V101-011` | Low | **ACCEPTED RISK** | IPv6 8-hop ext header parser + `INSUFFICIENT_EVIDENCE` TLS marker verified; encrypted HTTPS L7 payloads and 5-feature CIC-IDS2017 boundaries documented in `docs/limitations.md`. |
| `AUD-V101-012` | Low | **RESOLVED** | `safe_log.rs` mutex-bounded rotation + `O_NOFOLLOW` on `n3xa_security.log`, `n3xa_daemon.log` rotation/reopen, atomic `alerts_history.json`, and signed `ledger_archives/` archival (`ledger.rs`). |
| `AUD-V101-013` | Low | **RESOLVED** | `xgboost-cpu==3.4.1` on Linux; zero proprietary runtime deps; `cargo deny` bans/sources clean. |
| `AUD-V101-014` | Info | **PARTIALLY RESOLVED** | All 7 SAST/SCA scanners (`cargo-audit`, `cargo-deny`, `pip-audit`, `osv-scanner`, `bandit`, `gitleaks`, `semgrep`) executed; Windows runtime execution gap documented in `AUD-V101F-002`. |
| `AUD-V101-015` | Info | **RESOLVED** | Positive controls confirmed intact (`sha256sum` checks pass, zero non-FFI unsafe blocks). |
| `AUD-V101R-001` | Medium | **RESOLVED** | Python `RuleEngine.reload()` invokes `n3xa_core::verify_signed_ruleset_py` (`ML-DSA-65` over canonical LF bytes, strict metadata & key status check, no SHA-256 fallback). All 12 attack/rollback scenarios pass in `test_rule_engine.py`. |
| `AUD-V101R-002` | Low | **RESOLVED** | Persistent `session_generation` (`Claims.auth_gen`), mandatory non-loopback TLS (`tokio-rustls`), and `N3XA_TRUSTED_PROXIES` right-to-left XFF parsing verified by Rust unit & live TLS 1.3 handshake tests. |
| `AUD-V101R-003` | Low | **RESOLVED** | `safe_log.rs`, `n3xa_cli.py`, and authenticated ledger segment archival verified by Rust tests and release CLI `ledger archive` / `verify --all-archives`. |
| `AUD-V101R-004` | Info | **RESOLVED** | Closed-enum schema, mandatory safety controls, and `RuleEngineHandle` invariants verified intact. |

---

## 3. Newly Discovered Findings (Read-Only Stage 2)

### `AUD-V101F-001` [LOW] — Direct TLS Acceptor Lacks Per-Connection Handshake Timeout & Concurrency Limit
- **Affected Component**: HTTPS Server Listener (`n3xa-core/src/server.rs:640-660`, `serve_tls_until_shutdown`)
- **Description**: When bound directly with `N3XA_TLS_CERT`/`N3XA_TLS_KEY` on a network interface (`0.0.0.0`), `serve_tls_until_shutdown` spawns an unbounded `tokio` task per incoming TCP connection and awaits `acceptor_c.accept(tcp_stream).await` and `Http1Builder::new().serve_connection(...)` without a TLS handshake timeout, HTTP header read timeout, or connection concurrency semaphore.
- **Evidence**: `n3xa-core/src/server.rs:645-656`.
- **Preconditions**: Administrative port directly reachable by untrusted network clients without a front-end reverse proxy (Nginx/Caddy/Envoy) or host firewall ACL.
- **Security Impact**: Slowloris / un-completed TLS ClientHello socket exhaustion on the administrative API listener (`DoS`).
- **Exploitability Assessment**: **Low** (loopback binding or reverse-proxy deployment mitigates internet exposure).
- **Recommended Remediation**: Wrap `acceptor_c.accept` in a `tokio::time::timeout(Duration::from_secs(10), ...)`, configure `Http1Builder::header_read_timeout`, and bound concurrent handshakes/connections via `tokio::sync::Semaphore` in a subsequent release.
- **Verification Status**: Open (documented only; not altered during read-only audit).

### `AUD-V101F-002` [LOW] — Windows NTFS Reparse-Point / Runtime Execution Unverified on Linux Host
- **Affected Component**: `n3xa-core/src/security_acl.rs` (`win_acl`, `open_no_follow_append` at lines `530-539`), `n3xa-core/src/bio_isolation.rs`, `n3xa.bat`
- **Description**:
  1. Windows protected NTFS DACL enforcement (`SetNamedSecurityInfoW` with `PROTECTED_DACL_SECURITY_INFORMATION`, `GetNamedSecurityInfoW` owner/SDDL verification), `win_acl`, `New-NetFirewallRule` calls, Npcap linking, and `n3xa.bat` were inspected statically and tested via cross-platform SDDL unit logic (`test_sddl_*`), but have **not** been compiled or executed on an actual Windows OS host.
  2. In `security_acl.rs:530-539`, the `#[cfg(not(unix))]` fallback of `open_no_follow_append` uses `fs::symlink_metadata` pre-check without Win32 `FILE_FLAG_OPEN_REPARSE_POINT` at `OpenOptions` open time.
- **Security Impact**: Unverified runtime behavior on Windows hosts; narrow TOCTOU window on append opens in shared Windows directories.
- **Recommendation**: Execute full CI test matrix + live ACL checks on Windows (`x86_64-pc-windows-msvc`), and add `FILE_FLAG_OPEN_REPARSE_POINT` check on Windows `OpenOptions` in a future patch.
- **Verification Status**: Open (documented platform limitation).

### `AUD-V101F-003` [LOW] — Unmaintained Upstream Notices & Archived Legacy Dilithium Crate
- **Affected Component**: `n3xa-core/Cargo.lock` (`pqcrypto-dilithium 0.5.0`, `pqcrypto-internals 0.2.11`, `pqcrypto-traits 0.3.5`, `chrono 0.4.44`)
- **Description**:
  - `pqcrypto-dilithium 0.5.0` triggers `RUSTSEC-2026-0593` (non-conforming signature boundary mismatch when `avx2` is enabled) and unmaintained notices (`RUSTSEC-2024-0380`, `RUSTSEC-2026-0162`, `RUSTSEC-2026-0163`). N3XA configures `default-features = false, features = ["std"]` in `Cargo.toml`, disabling `avx2` and `neon` completely so the vulnerable code path is **not compiled or reachable**, and isolates legacy Dilithium3 strictly to read-only v1.0.0 verification (`--no-default-features` excludes it entirely).
  - `chrono 0.4.44` carries `RUSTSEC-2026-0543` (`unmaintained`, zero CVE), used only for local log timestamps.
- **Verification Status**: Mitigated / Theoretical (`avx2` path disabled). Migrate `chrono` to `jiff`/`time` and plan legacy Dilithium3 deprecation in v2.0.

---

## 4. Automated Scanner Summary (Frozen Stage 2 Read-Only Execution)

| Tool | Version | Scope | Final Frozen Result |
| --- | --- | --- | --- |
| `cargo-audit` | `0.23.0` | `n3xa-core/Cargo.lock` (183 deps) | `serde_json` CVEs eliminated (`1.0.157`); `rustls-pemfile` removed; `1` scanner advisory (`RUSTSEC-2026-0593` on `pqcrypto-dilithium 0.5.0` — `avx2` disabled) + `4` unmaintained notices (`chrono`, `pqcrypto-*`). |
| `cargo-deny` | `0.22.3` | `n3xa-core/Cargo.toml` | `bans ok`, `sources ok` (0 license violations); `advisories` flags the same `pqcrypto-*` + `chrono` entries above. |
| `pip-audit` | `2.10.1` | `requirements.lock` (11 wheels) | **0 known vulnerabilities** (`No known vulnerabilities found`). |
| `osv-scanner` | `2.8.0` | `Cargo.lock` (182) + `requirements.txt` (11) | 0 Python CVEs; 5 Rust RustSec items matching `cargo-audit`. |
| `bandit` | `1.9.4` | Python codebase (`4,888` LoC) | **0 High**, `5` Medium (4 benign `"0.0.0.0"` comparison `B104` false positives; 1 scheme-validated `_safe_http_urlopen` `B310`), `44` Low. |
| `gitleaks` | `8.30.1` | Git history + source dirs + `.` | **0 secrets** across commit history and all tracked source/doc/rule/test directories (5 build `.rmeta` matches inside `n3xa-core/target/` only). |
| `semgrep` | `1.190.0` | 66 git-tracked files (`p/security-audit`, `p/rust`, `p/python`) | `14` informational/review hits across `unsafe` Win32/libc ACL/dup2 calls, `current_exe()`/`args()` path hints, and `_safe_http_urlopen`. |

---

**Decision**: **`RELEASE READY WITH DOCUMENTED LIMITATIONS`**

The frozen Linux verification identified no unresolved Critical, High, or actionable Medium findings. Three new Low findings remain open and are documented in this report (`AUD-V101F-001` through `AUD-V101F-003`).

- No unresolved Critical or High vulnerabilities identified.
- No unresolved actionable Medium findings identified.
- No authentication bypasses, hash-only signature downgrades, or unauthenticated telemetry leaks identified in the tested scope.
- Remaining documented limitations and accepted risks:
  1. Live Windows runtime validation (NTFS ACLs, `n3xa.bat`, Npcap, firewall commands) was unavailable on this Linux host (`AUD-V101F-002`).
  2. Direct `0.0.0.0` TLS listener lacks per-connection TLS handshake timeout / connection limit; terminate public internet exposure behind a hardened reverse proxy (`AUD-V101F-001`).
  3. Optional legacy Dilithium3 crate (`pqcrypto-dilithium`) and `chrono` carry upstream maintenance notices (`RUSTSEC-2026-0593`; `avx2` disabled at compile time).
  4. Encrypted HTTPS L7 payload inspection and CIC-IDS2017 feature-space tradeoffs remain out of scope for v1.0.x (`docs/limitations.md`).
