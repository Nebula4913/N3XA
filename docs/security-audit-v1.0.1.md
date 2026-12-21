# N3XA v1.0.1 — Independent Read-Only Security Audit Report

- **Audit Scope**: N3XA `release/v1.0.1` workspace (`/home/yash/yash personal/aaaaa1/n3xa`), post-Stage-1 implementation and regression validation.
- **Audit Mode**: Strictly **read-only** independent assessment. No source files, dependencies, models, configurations, thresholds, or test vectors were modified during this audit.
- **Host Platform Tested**: Linux (`x86_64`, Python `3.14.10`, Rust `1.100.0`).
- **Date**: 2026-12-20

---

## 1. Executive Summary & Severity Tally

| Severity | Count | Key Themes |
| --- | ---: | --- |
| **Critical** | **0** | None identified (`0` `unsafe` Rust blocks; fail-closed ML/keystore/JWT checks active when configured). |
| **High** | **2** | Default development admin password active when `N3XA_ENV` is unset (`AUD-V101-001`); `jsonwebtoken 9.3.1` `CVE-2026-25537` (`AUD-V101-002`, mitigated in depth). |
| **Medium** | **6** | Local privilege escalation vector on `setcap` binary via Python path env vars (`AUD-V101-003`); unauthenticated telemetry endpoints (`AUD-V101-004`); global login rate-limiter DoS (`AUD-V101-005`); plaintext `.sec` keys without `N3XA_KEY_PASSPHRASE` (`AUD-V101-006`); ledger audit `tampered_entries` undercount on re-signed chain break & 16 KB tail seek (`AUD-V101-007`); non-reachable dependency advisories & unpinned `>=` Python specs (`AUD-V101-008`). |
| **Low** | **5** | Unbounded quarantine list & non-atomic `blocked_ips.json` append (`AUD-V101-009`); `AdminSessionManager` `NaN`/clock-regression `.unwrap()` (`AUD-V101-010`); TLS/IPv6-ext/IF-download evasion boundaries (`AUD-V101-011`); unrotated log/ledger growth (`AUD-V101-012`); transitive proprietary `nvidia-nccl-cu13` wheel license (`AUD-V101-013`). |
| **Informational** | **2** | Scanner unavailability & untested Windows host runtime (`AUD-V101-014`); verified positive security controls (`AUD-V101-015`). |
| **Total Findings** | **15** | — |

### Summary of Confirmed vs. Theoretical Issues
- **Confirmed exploitable / configuration risks under default deployment**: `AUD-V101-001` (default password `n3xa-dev-admin` active unless `N3XA_ENV=production` or `N3XA_ADMIN_PASSWORD` is configured), `AUD-V101-003` (if `CAP_NET_RAW`/`CAP_NET_ADMIN` is set on world-executable binary), `AUD-V101-004` (unauthenticated `/api/stats` and `/api/alerts`), `AUD-V101-005` (global 15/min login lockout), `AUD-V101-006` (plaintext `0600` private key when `N3XA_KEY_PASSPHRASE` unset).
- **CVEs / RustSec Advisories Identified**:
  - `CVE-2026-25537` (`jsonwebtoken 9.3.1` < `10.3.0`) — Present in `Cargo.lock`, mitigated in depth by signature verification prior to claim extraction and server-side session checks (`AUD-V101-002`).
  - `RUSTSEC-2026-0386` (`tokio 1.52.3` < `1.53.3`) — Present in `Cargo.lock`, **not reachable** (`AsyncFd::new` unused) (`AUD-V101-008`).
  - `RUSTSEC-2026-0177` (`pyo3 0.27.2` < `0.29.0`) — Present in `Cargo.lock`, **not reachable** (`PyCFunction::new_closure` unused) (`AUD-V101-008`).
  - Verified already-patched crate versions in `Cargo.lock`: `fips204 0.5.1` (`RUSTSEC-2026-0682` fixed in `>= 0.5.1`), `ring 0.17.14` (`RUSTSEC-2025-0009` fixed in `>= 0.17.12`).

---

## 2. Tools Executed, Versions & Audit Limitations

### Tools Executed
| Tool / Check | Version / Method | Scope Covered |
| --- | --- | --- |
| `cargo` / `rustc` | `cargo 1.100.0`, `rustc 1.100.0` | Dependency resolution (`Cargo.lock`, 178 crates) |
| `cargo clippy` | `clippy 0.1.100` (`--all-targets -- -D warnings`) | Rust static lint & soundness checks (0 warnings) |
| Pattern & `unsafe` scan | `ripgrep` (`rg`) over `n3xa-core/`, `n3xa_cli.py`, `static/` | `unsafe`, `.unwrap()`, `expect(`, `Command::new`, auth/CORS/XSS patterns |
| Dependency & License script | `.venv` Python `3.14.10` (`tomllib`, `importlib.metadata`) | Exact versions & licenses of 178 Cargo crates + 12 `.venv` packages |
| Advisory lookups | Web search across RustSec / NVD / CVE databases | `Cargo.lock` & `.venv` package versions |
| Manual source review | Line-by-line review of all Rust, Python, HTML/JS & shell code | Auth, crypto lifecycle, API, capture, flow, isolation, ML |

### Tools Unavailable & Components Not Tested
| Unavailable Tool / Untested Area | Reason / Impact |
| --- | --- |
| `cargo-audit`, `cargo-deny`, `pip-audit`, `osv-scanner` | **Not installed** in sandboxed Linux environment. Automated offline advisory DB matching did not run; advisories were cross-checked manually against exact `Cargo.lock` / `pip list` versions via search. Transitive minor crates beyond primary dependencies may contain unreported advisories. |
| `semgrep`, `bandit`, `gitleaks` | **Not installed** in sandboxed Linux environment. Static security and secret scanning relied on `cargo clippy -- -D warnings`, targeted regex scans, and manual code review. |
| Windows runtime (`win32`) | Audit ran on Linux `x86_64`. Windows `netsh advfirewall`, Npcap SDK linking, NTFS ACLs, and `n3xa.bat` were inspected statically but **not executed on Windows**. |
| Privileged live `CAP_NET_RAW` / `nftables` drop execution | Packet capture socket creation and real kernel packet dropping require host root / `CAP_NET_RAW` / `CAP_NET_ADMIN` outside unprivileged sandbox execution; packet parser, protection allowlists, and non-privileged failure handling were verified empirically. |

---

## 3. Detailed Security Findings

### `AUD-V101-001` [HIGH] — Default Admin Password (`n3xa-dev-admin`) Active Out-of-the-Box & Unsalted SHA-256 Option
- **Affected Component**: Authentication & CLI Initialization (`n3xa-core/src/server.rs`, `n3xa_cli.py`, `.env.example`)
- **Description**: `verify_admin_credentials()` defaults `N3XA_ENV` to `"development"` when unset and accepts the hardcoded fallback password `"n3xa-dev-admin"` if neither `N3XA_ADMIN_PASSWORD` nor `N3XA_ADMIN_PASSWORD_HASH` is set. Neither `.env.example` nor `n3xa init` (`n3xa_cli.py`) sets `N3XA_ENV=production` or generates an admin credential. Additionally, `N3XA_ADMIN_PASSWORD_HASH` compares an unsalted single-pass SHA-256 digest without slow KDF stretching.
- **Evidence & Code Location**:
  - `n3xa-core/src/server.rs:444-467` (`Sha256::new()`, `let env_mode = std::env::var("N3XA_ENV").unwrap_or_else(|_| "development".to_string());`, `else if ct_eq(password.as_bytes(), b"n3xa-dev-admin")`)
  - `n3xa_cli.py:254-273` (`cmd_init` generates `N3XA_JWT_SECRET` without generating `N3XA_ADMIN_PASSWORD` or setting `N3XA_ENV`)
- **Preconditions**: Operator deploys using `./n3xa init` and `./n3xa start` without manually setting `N3XA_ENV=production` and `N3XA_ADMIN_PASSWORD`.
- **Security Impact**: Any local user (or remote attacker if `N3XA_HOST=0.0.0.0`) can log in to `/api/auth/login` as `admin` with `"n3xa-dev-admin"`, toggle active IPS mode, quarantine/unblock arbitrary IP addresses, and append break-glass ledger entries.
- **Exploitability Assessment**: **High / Trivially Exploitable** on default installs without explicit admin credentials.
- **Recommended Remediation**:
  1. Require explicit configuration of `N3XA_ADMIN_PASSWORD_HASH` (or `N3XA_ADMIN_PASSWORD`), and have `n3xa init` generate a unique random admin password or prompt securely while setting `N3XA_ENV=production`.
  2. Replace unsalted SHA-256 comparison with Argon2id (or `ring::pbkdf2` with per-user random salt and $\ge 600{,}000$ iterations).
  3. Disable hardcoded fallback credentials outside `#[cfg(test)]`.
- **Verification Status**: Confirmed by source inspection (`n3xa-core/src/server.rs:440-467`, `n3xa_cli.py:254-273`).

---

### `AUD-V101-002` [HIGH] — `jsonwebtoken 9.3.1` Vulnerable to `CVE-2026-25537` (Type Confusion)
- **Affected Component**: Dependency / JWT Authentication (`n3xa-core/Cargo.toml`, `n3xa-core/Cargo.lock`, `n3xa-core/src/auth.rs`)
- **Description**: `n3xa-core/Cargo.toml` specifies `jsonwebtoken = "9"`, resolving to `9.3.1` in `Cargo.lock`. Versions `< 10.3.0` are affected by `CVE-2026-25537`, a type-confusion issue where malformed claim types (e.g., string vs integer `exp`/`nbf`) could alter validation semantics in certain decoding patterns.
- **Evidence & Code Location**:
  - `n3xa-core/Cargo.toml:26` (`jsonwebtoken = "9"`)
  - `n3xa-core/Cargo.lock` (`jsonwebtoken` version `9.3.1`)
  - `n3xa-core/src/auth.rs:108-117` (`decode::<Claims>(token, &DecodingKey::from_secret(...), &validation)`)
- **Preconditions**: Attacker must obtain a signed token containing a non-numeric `exp` claim (requires access to `N3XA_JWT_SECRET` unless pre-issued).
- **Security Impact**: Theoretical claim-validation confusion / expiration bypass.
- **Exploitability Assessment**: **Low (Mitigated in Depth)**. N3XA enforces HS256 signature verification prior to claim deserialization (`Claims.exp` requires a typed Rust `usize`, rejecting JSON strings at serde deserialization), AND `require_auth` independently verifies active session TTL in `AdminSessionManager` (`n3xa-core/src/server.rs:163-175`).
- **Recommended Remediation**: Upgrade `jsonwebtoken` to `>= 10.3.0` and regenerate `Cargo.lock`.
- **Verification Status**: Confirmed present in `Cargo.lock`; mitigation confirmed in `auth.rs` & `server.rs`.

---

### `AUD-V101-003` [MEDIUM] — Local Privilege Escalation Risk When `CAP_NET_RAW`/`CAP_NET_ADMIN` Binary Honors Untrusted Python Env Vars
- **Affected Component**: Embedded PyO3 Runtime Discovery (`n3xa-core/src/brain.rs`, `n3xa-core/python/brain.py`)
- **Description**: To ensure portability with Linux virtual environments, `Brain::new()` resolves Python paths from `N3XA_VENV`, `VIRTUAL_ENV`, `PYO3_PYTHON`, and `N3XA_PYTHON_DIR`, and `N3xaBrain` honors `N3XA_MODEL_DIR`. When an administrator grants Linux capabilities (`setcap cap_net_raw,cap_net_admin=eip n3xa`), if the binary remains executable by unprivileged local users (`0755`), a local attacker can set `N3XA_PYTHON_DIR=/tmp/evil` and execute arbitrary Python code carrying inherited kernel capabilities (assuming `prctl`/ambient or effective capabilities apply cleanly — note Linux removes non-root capability ambient elevation only for LD_* vars via `AT_SECURE`, NOT custom application `N3XA_*` env vars!).
- **Evidence & Code Location**:
  - `n3xa-core/src/brain.rs:85-175` (`resolve_venv_site_packages`, `resolve_python_dirs` reading `N3XA_VENV`, `VIRTUAL_ENV`, `PYO3_PYTHON`, `N3XA_PYTHON_DIR`)
  - `n3xa-core/python/brain.py:421-425` (`N3XA_MODEL_DIR`)
- **Preconditions**: Operator grants `CAP_NET_RAW` / `CAP_NET_ADMIN` to `n3xa` binary while allowing untrusted local users execute permissions on it.
- **Security Impact**: Local unprivileged user executes arbitrary Python (`brain.py`) with `CAP_NET_RAW` (raw traffic sniffing) or `CAP_NET_ADMIN` (firewall manipulation).
- **Exploitability Assessment**: **Medium** (requires local shell access + privileged `setcap` binary without group-restricted `0750` permissions).
- **Recommended Remediation**:
  1. Document and enforce `chown root:n3xa && chmod 0750 n3xa` before running `setcap` so unprivileged users cannot execute the capability-bearing binary directly.
  2. Ignore `N3XA_PYTHON_DIR`, `N3XA_VENV`, `VIRTUAL_ENV`, `PYO3_PYTHON`, and `N3XA_ALLOW_FALLBACK` in `brain.rs` / `brain.py` when `libc::getauxval(libc::AT_SECURE) != 0` or `geteuid() != getuid()`.
- **Verification Status**: Confirmed by source inspection (`n3xa-core/src/brain.rs:85-175`).

---

### `AUD-V101-004` [MEDIUM] — Unauthenticated Telemetry Exposure (`/api/stats`, `/api/alerts`, `/`) & Unimplemented `/ws` Route
- **Affected Component**: HTTP/API Server (`n3xa-core/src/server.rs`, `ARCHITECTURE.md`)
- **Description**: `/api/stats`, `/api/alerts`, and `/` are mounted in `public_routes` without JWT authentication, exposing source/destination IPs, threat labels, CVSS scores, RAG reasons, blocked IPs, and IPS mode state to any caller that can connect to the HTTP listener. Additionally, `/ws` referenced in documentation/dashboard fallback is not mounted as a WebSocket handler in `build_router`.
- **Evidence & Code Location**:
  - `n3xa-core/src/server.rs:226-243` (`public_routes` includes `/`, `/api/stats`, `/api/alerts`; no `/ws` route registered)
- **Preconditions**: Caller reaches bind socket (`127.0.0.1:5000` locally, or remote network if operator configures `N3XA_HOST=0.0.0.0`).
- **Security Impact**: Information disclosure of detected internal hosts, attacker targets, defense posture (`ips_mode`), and active blocklists.
- **Exploitability Assessment**: **Medium** (direct HTTP GET when bound locally/networked; mitigated on single-user localhost hosts).
- **Recommended Remediation**: Move `/api/stats` and `/api/alerts` into `protected_routes` (or provide a minimal authenticated boot gate in the SOC UI), remove stale `/ws` references or implement authenticated WebSockets, and warn loudly if binding non-loopback `0.0.0.0` without TLS/proxy auth.
- **Verification Status**: Confirmed by source inspection and live HTTP `/api/stats` CLI test.

---

### `AUD-V101-005` [MEDIUM] — Global Login Rate Limiter Enables Unauthenticated Admin Lockout DoS
- **Affected Component**: Authentication Endpoint (`n3xa-core/src/server.rs`)
- **Description**: `LOGIN_RATE_LIMITER` enforces a single global sliding limit of 15 attempts per 60 seconds across all clients combined rather than keying per client/username with bounded buckets.
- **Evidence & Code Location**:
  - `n3xa-core/src/server.rs:112-129` (`check_login_rate_limit()` checks single `VecDeque<Instant>`)
  - `n3xa-core/src/server.rs:579-586` (`login()` rejects with `429` globally once `attempts.len() >= 15`)
- **Preconditions**: An attacker sends 15 failed `POST /api/auth/login` requests per minute to the API listener.
- **Security Impact**: Denial of Service blocking legitimate SOC operators from logging into the admin dashboard or executing emergency quarantine/break-glass controls.
- **Exploitability Assessment**: **Medium** (trivial against exposed or shared-host API).
- **Recommended Remediation**: Rate-limit per source socket IP (`ConnectInfo<SocketAddr>`) + per-username backoff using a bounded LRU map rather than a single global queue.
- **Verification Status**: Confirmed by source inspection (`n3xa-core/src/server.rs:112-129`).

---

### `AUD-V101-006` [MEDIUM] — Unencrypted Private Key Storage by Default & Soft Permission Handling Outside `N3XA_ENV=production`
- **Affected Component**: Cryptographic Keystore (`n3xa-core/src/ledger.rs`, `n3xa_cli.py`)
- **Description**: Unless `N3XA_KEY_PASSPHRASE` is explicitly set, ML-DSA-65 secret keys are persisted unencrypted (`.sec` with POSIX `0600`), and the warning banner is suppressed when `N3XA_ENV` defaults to `"development"`. Additionally, `check_secret_file_permissions()` only fails closed on overly permissive `.sec` permissions when `N3XA_ENV == "production"`; in default mode it performs an auto-`chmod 0600` after a potentially world-readable exposure window. On Windows (`#[cfg(not(unix))]`), DACL permissions on `.sec` / `.env` are not programmatically restricted.
- **Evidence & Code Location**:
  - `n3xa-core/src/ledger.rs:365-391` (`check_secret_file_permissions` auto-chmods in non-production)
  - `n3xa-core/src/ledger.rs:536-545` (`if env_mode == "production" { eprintln!(...) }` plaintext `.sec` warning suppressed in default mode)
- **Preconditions**: Default startup without `N3XA_KEY_PASSPHRASE` or `N3XA_ENV=production`.
- **Security Impact**: Local filesystem backup snapshots, misconfigured Windows inherited ACLs, or unprivileged read exposure before auto-`chmod` can expose ML-DSA-65 signing keys, allowing an attacker to forge valid ledger entries.
- **Exploitability Assessment**: **Medium** (requires local disk read access to keystore directory).
- **Recommended Remediation**: Emit the unencrypted-key warning in all environments, fail closed on permissive secret file modes regardless of `N3XA_ENV`, prompt for or generate passphrase-encrypted envelopes in `n3xa init`, and enforce Windows restricted ACLs (`icacls` / Win32 SD) on `.sec` and `.env`.
- **Verification Status**: Confirmed by source inspection (`n3xa-core/src/ledger.rs:365-391, 536-545`).

---

### `AUD-V101-007` [MEDIUM] — Ledger Audit Undercounts `tampered_entries` on Re-Signed Chain Break & 16 KB Tail Seek Limit
- **Affected Component**: Cryptographic Security Ledger (`n3xa-core/src/ledger.rs`)
- **Description**:
  1. In `audit_full_chain()`, when an entry carries a valid signature (`sig_res` valid) yet breaks the SHA-256 hash chain (`recorded_hash != expected_hash`), `failure_line` and `failure_reason` are set and `chain_intact` properly evaluates to `false`, **but** `tampered` (`tampered_entries`) is not incremented for that line (`valid` was already incremented at line 1146).
  2. In `reconstruct_chain_head()`, seeking only `min(file_len, 16384)` bytes from EOF (`ledger.rs:824`) recovers ~3 ML-DSA-65 lines (~4.5 KB each). If break-glass `reason` strings are very large (> 16 KB, since `sanitize_ledger_field` currently does not truncate length), `reconstruct_chain_head()` could fail to see a valid `|`-delimited hash line and reset `current_root_hash` to `"GENESIS"` on restart.
- **Evidence & Code Location**:
  - `n3xa-core/src/ledger.rs:824-848` (`seek_bytes = std::cmp::min(file_len, 16384)`)
  - `n3xa-core/src/ledger.rs:1227-1235` (`if recorded_hash != expected_hash` does not increment `tampered += 1`)
- **Preconditions**: Line truncation/insertion using a possessed key, or break-glass `reason` payload exceeding ~11 KB at file tail before restart.
- **Security Impact**: `chain_intact` still fails closed (`false`), preventing silent acceptance of forged ledgers, though reporting metrics (`valid_entries` vs `tampered_entries`) are slightly inconsistent on valid-sig hash breaks and oversized entries can force an unexpected restart chain break.
- **Exploitability Assessment**: **Low-to-Medium** (requires admin break-glass bloat or key compromise; tamper still caught by `chain_intact == false`).
- **Recommended Remediation**: Cap `sanitize_ledger_field` length (e.g., 1,024 UTF-8 chars), expand/walk backward in chunks in `reconstruct_chain_head` until the last valid line is parsed, and increment `tampered` (decrementing `valid`) whenever `recorded_hash != expected_hash`.
- **Verification Status**: Confirmed by source inspection (`n3xa-core/src/ledger.rs:824-848, 1227-1235`).

---

### `AUD-V101-008` [MEDIUM] — Non-Reachable Crate Soundness Advisories & Unpinned Python `>=` Dependency Specs
- **Affected Component**: Rust & Python Dependency Management (`n3xa-core/Cargo.toml`, `n3xa-core/Cargo.lock`, `requirements.txt`, `pyproject.toml`)
- **Description**:
  - **`tokio 1.52.3`** (`RUSTSEC-2026-0386`, fixed in `>= 1.53.3`): I/O safety soundness flaw in `AsyncFd::new`. **Confirmed unreachable** in N3XA (`rg` shows zero references to `AsyncFd`).
  - **`pyo3 0.27.2`** (`RUSTSEC-2026-0177`, fixed in `>= 0.29.0`): Missing `Sync` bound on `PyCFunction::new_closure`. **Confirmed unreachable** in N3XA (`rg` shows zero references to `new_closure`).
  - **`pqcrypto-dilithium 0.5.0`** (`Cargo.toml` default feature `legacy-dilithium3`): Retained for read-only v1.0.0 signature verification; depends on upstream `PQClean` C bindings. Disable cleanly if fresh deployment via `--no-default-features`.
  - **Python `requirements.txt` / `pyproject.toml`**: Uses open `>=` constraints without hashes or a pinned lockfile, exposing clean-environment `pip install` runs to future unreviewed PyPI releases or dependency confusion if internal package indices are misconfigured.
- **Evidence & Code Location**:
  - `n3xa-core/Cargo.lock` (`tokio 1.52.3`, `pyo3 0.27.2`, `pqcrypto-dilithium 0.5.0`)
  - `requirements.txt:3-7`, `pyproject.toml:30-35`
- **Preconditions**: Fresh installs on unpinned PyPI / Cargo builds, or future code changes calling `AsyncFd` / `new_closure`.
- **Security Impact**: Theoretical memory soundness risk if deprecated APIs were later called; supply-chain drift on unpinned Python installs.
- **Exploitability Assessment**: **Unreachable / Low-to-Medium theoretical risk** in current v1.0.1 binaries.
- **Recommended Remediation**: Upgrade `tokio` (`>= 1.53.3`) and `pyo3` (`>= 0.29.0`) when updating `Cargo.lock`, and generate a hash-pinned `requirements.lock` for production deployments.
- **Verification Status**: Crate versions and zero call-site reachability confirmed locally.

---

### `AUD-V101-009` [LOW] — Unbounded Quarantine List, Missing Kernel Firewall TTL & Non-Atomic `blocked_ips.json` Appends
- **Affected Component**: Host Isolation & Main Loop (`n3xa-core/src/main.rs`, `n3xa-core/src/bio_isolation.rs`)
- **Description**: In active IPS mode, `SharedState::blocked_ips`, kernel firewall sets/rules (`nft`/`iptables`/`netsh`), and `blocked_ips.json` have no capacity bound or automatic expiration TTL. In addition, `BioIsolation::isolate` opens `blocked_ips.json` in append mode without an in-process mutex like `ALERT_DISK_LOCK`.
- **Evidence & Code Location**:
  - `n3xa-core/src/main.rs:593-618` (`s.blocked_ips.push(block_entry)` without cap or eviction)
  - `n3xa-core/src/bio_isolation.rs:301-306` (`OpenOptions::new().create(true).append(true).open(&self.blocklist_path)`)
- **Preconditions**: Active IPS mode (`N3XA_IPS_MODE=true`) exposed to high-cardinality spoofed source IP floods.
- **Security Impact**: Progressive RAM, disk, and kernel firewall rule growth under sustained spoofed floods; potential JSON line interleaving if called concurrently.
- **Exploitability Assessment**: **Low-to-Medium** (requires spoofed-IP DoS while running in IPS mode).
- **Recommended Remediation**: Cap `blocked_ips` (e.g., max 10,000 rules with TTL expiry/auto-unblock in `nftables` using `timeout` sets) and guard `blocked_ips.json` with a mutex.
- **Verification Status**: Confirmed by source inspection (`main.rs:593-618`, `bio_isolation.rs:301-306`).

---

### `AUD-V101-010` [LOW] — Unchecked `unwrap()` in `AdminSessionManager` Time & Eviction Paths
- **Affected Component**: Admin Session Profiling (`n3xa-core/src/admin_session.rs`)
- **Description**: `now_secs()` calls `.unwrap()` on `SystemTime::now().duration_since(UNIX_EPOCH)`, and LRU eviction uses `a.1.last_activity.partial_cmp(&b.1.last_activity).unwrap()`.
- **Evidence & Code Location**:
  - `n3xa-core/src/admin_session.rs:64-67`, `n3xa-core/src/admin_session.rs:205`
- **Preconditions**: Host system RTC set prior to 1970-01-01 UTC, or `NaN` value injected directly into `last_activity` (API handlers always use finite `now_secs()`).
- **Security Impact**: Thread/process panic causing API or monitor unavailability.
- **Exploitability Assessment**: **Low** (requires broken host clock or direct internal struct mutation).
- **Recommended Remediation**: Replace `.unwrap()` with `.unwrap_or_default()` and `.total_cmp(...)` matching `flow.rs` and `server.rs`.
- **Verification Status**: Confirmed by source inspection.

---

### `AUD-V101-011` [LOW] — Detection Evasion Envelope: TLS Opacity, IPv6 Extension Headers & Asymmetric IF Safeguard
- **Affected Component**: Capture Parser & Hybrid ML Engine (`n3xa-core/src/capture.rs`, `n3xa-core/python/brain.py`)
- **Description**:
  1. `flow.rs` L7 SQLi/XSS/Slowloris inspection only inspects cleartext TCP HTTP samples up to 512 bytes; encrypted TLS/HTTPS L7 attacks remain invisible without TLS termination/WAF (`docs/limitations.md`).
  2. `capture.rs` checks IPv6 `next_header` (`ip_header[6]`) directly against TCP (`6`) / UDP (`17`) without walking IPv6 extension headers (`0`, `43`, `44`, `60`, etc.).
  3. The Isolation Forest download safeguard (`brain.py:625-642`) clears `iso_score = -1` when XGBoost predicts `BENIGN` with `>= 0.995` confidence, `bwd > fwd`, `avg_bpp <= 3000`, `bps < 1_000_000`, `pps < 1000`, `fwd + bwd < 2000`, `raw_if >= -0.78`, and `behavioral_error <= 0.5`. A sophisticated C2/exfil channel mimicking slow asymmetric client-download packet counts (`bwd > fwd`) with high jitter (`CV > 0.28`) could evade both the behavioral tracker and Isolation Forest if `raw_if >= -0.78`.
- **Evidence & Code Location**:
  - `n3xa-core/src/capture.rs:251-267` (`ip_header[6] as u32` direct next-header read)
  - `n3xa-core/python/brain.py:625-642` (downstream download safeguard)
- **Preconditions**: Adversary uses TLS encryption, IPv6 extension headers, or low-rate traffic shaping below behavioral thresholds.
- **Security Impact**: False-negative evasion on tailored stealth traffic.
- **Exploitability Assessment**: **Low-to-Medium** (expected boundary of unencrypted host-flow NIDS; clearly documented).
- **Recommended Remediation**: Add IPv6 extension-header chain walking in `capture.rs`, pair N3XA with a TLS-terminating WAF for HTTPS payloads, and expand multi-feature ML training (e.g., byte asymmetry + intra-flow IAT quantiles) in v2.0.
- **Verification Status**: Confirmed by source inspection and empirical evaluation boundary analysis.

---

### `AUD-V101-012` [LOW] — Unrotated Security, Daemon, and Ledger Log Files
- **Affected Component**: Runtime Logging (`n3xa-core/src/main.rs`, `n3xa_cli.py`, `n3xa-core/src/ledger.rs`)
- **Description**: `n3xa_security.log`, `n3xa_daemon.log`, and `ledger.log` grow monotonically via append without built-in size rotation or retention limits (unlike `alerts_history.json` which truncates at 1,000 entries).
- **Evidence & Code Location**:
  - `n3xa-core/src/main.rs:29-37` (`append_to_security_log`), `n3xa_cli.py:534` (`DAEMON_LOG_FILE`), `n3xa-core/src/ledger.rs:1255` (`append_signed_body`)
- **Preconditions**: High alert rate over long uptime without external `logrotate`.
- **Security Impact**: Gradual local disk consumption / eventual logging failure if filesystem fills.
- **Exploitability Assessment**: **Low** (long-duration high-volume network events or `N3XA_LEDGER_LOG_ALL_FLOWS=true`).
- **Recommended Remediation**: Provide a `logrotate` configuration template and optional rotation/checkpointing for `n3xa_security.log` and signed archived ledger segments.
- **Verification Status**: Confirmed by source inspection.

---

### `AUD-V101-013` [LOW / COMPLIANCE] — Transitive Proprietary Package (`nvidia-nccl-cu13`) in Python `xgboost` Wheel
- **Affected Component**: Python Environment (`requirements.txt`, `.venv` packages)
- **Description**: Installing standard PyPI `xgboost 3.4.1` on Linux x86_64 transitively installs `nvidia-nccl-cu13 2.32.7` carrying license `LicenseRef-NVIDIA-Proprietary`, even though N3XA executes CPU-only inference.
- **Evidence & Code Location**:
  - `.venv` package metadata inspect: `nvidia-nccl-cu13 2.32.7 LicenseRef-NVIDIA-Proprietary`. All other 11 Python packages and all 18 direct Rust dependencies use permissive OSI licenses (`Apache-2.0`, `MIT`, `BSD-3-Clause`, `ISC`).
- **Preconditions**: Installing default GPU-bundled PyPI `xgboost` wheel in Linux environments.
- **Security Impact**: No direct runtime exploitability; potential license-compliance conflict for strictly open-source redistribution or bloated wheel attack surface (~300+ MB native shared libraries unused by N3XA).
- **Recommended Remediation**: Evaluate `xgboost-cpu` for CPU-only deployment or document NVIDIA NCCL exclusion / notice in packaging docs.
- **Verification Status**: Confirmed against `.venv` `METADATA` files.

---

### `AUD-V101-014` [INFORMATIONAL] — Static Scanner Constraints & Unverified Windows Runtime
- **Affected Component**: Audit Coverage & Platform Matrix
- **Description**: Neither `cargo-audit`, `cargo-deny`, `pip-audit`, `osv-scanner`, `semgrep`, `bandit`, nor `gitleaks` is installed in the test environment, and Windows host execution paths (`bio_isolation.rs` `netsh advfirewall`, `n3xa.bat`, Npcap SDK linking) could not be runtime-tested on Linux.
- **Recommended Remediation**: Run `cargo audit`, `pip-audit`, and `bandit -r n3xa_cli.py n3xa-core/python tools` inside CI before tagging public releases, and run smoke validation on a Windows host with Npcap installed.
- **Verification Status**: Observed directly (`tool: NOT INSTALLED`).

---

### `AUD-V101-015` [INFORMATIONAL] — Positive Security Controls Verified
During Stage 2 inspection, the following critical hardening controls in N3XA v1.0.1 were verified intact:
- **Zero `unsafe` Rust code**: `rg -n "unsafe"` across `n3xa-core/src/`, `n3xa-core/python/`, and `n3xa_cli.py` returned zero occurrences.
- **Pickle-free primary ML path & SHA-256 verification**: `n3xa_v101_*.json` models load via native XGBoost JSON and pure NumPy tree arrays after SHA-256 validation (`verify_file_sha256`), failing closed on mismatch or missing libraries (`RuntimeError`, no `NameError: name 'np' is not defined`).
- **Safe firewall IP parsing & infrastructure protection**: `bio_isolation.rs` parses every IP through `IpAddr::parse` prior to `Command::new("nft" | "iptables" | "netsh")` (preventing shell/command injection) and blocks isolation of loopback, link-local (`169.254.0.0/16`, `fe80::/10`), RFC1918 `.1`/`.254` gateways, DNS resolvers, multicast, and self-IP.
- **Cryptographic primitives**: Active signatures use standardized NIST FIPS 204 `ML-DSA-65` (`fips204 0.5.1`) with domain separation (`N3XA-LEDGER-v1.0.1`), `ALG`/`KID` bound under signature, OS CSPRNG keygen, pairwise consistency checks, `0700`/`0600` file modes, and `PBKDF2-HMAC-SHA256` (600k rounds) + `AES-256-GCM` key wrapping.
- **Placeholder JWT rejected & dashboard XSS escaped**: `JwtConfig::new()` fails closed on the `.env.example` placeholder secret, `/api/ledger/recent` enforces admin role, `/api/admin/logout` invalidates active session state, and `n3xa-dashboard.html` escapes alert fields via `escapeHtml()` / `textContent`.

---

## 4. Operational Threat Model Summary

| Threat Actor / Scenario | Vector | Current Mitigation | Residual Risk |
| --- | --- | --- | --- |
| **External Network Attacker (IPS/IDS Link)** | SYN floods, port sweeps, cleartext HTTP SQLi/XSS/Slowloris, periodic C2 | Multi-window behavioral correlation, L7 512B inspector, ZTA/VQS, `nftables` blocking | TLS encryption hides L7 payloads (`AUD-V101-011`); spoofed flood can grow `blocked_ips` (`AUD-V101-009`). |
| **Local Unprivileged User / SSRF / Local Browser** | HTTP `127.0.0.1:5000` login brute force or default `n3xa-dev-admin`; local `N3XA_PYTHON_DIR` override on `setcap` binary | Restrictive CORS `localhost:5000`, `0600` `.env`, `0700`/`0600` `keys/` | **High** if `N3XA_ENV=production`/`N3XA_ADMIN_PASSWORD` unset (`AUD-V101-001`); **Medium** if `setcap` binary is `0755` (`AUD-V101-003`). |
| **Disk / Backup Attacker / Ledger Tamperer** | Modify `ledger.log`, strip `SIG:` lines, corrupt `n3xa_keystore.json`, swap `.json`/`.pkl` models | SHA-256 hash chain + FIPS 204 `ML-DSA-65`, fail-closed keystore load, fail-closed model SHA-256 checks | Plaintext `.sec` vulnerable if disk exposed without `N3XA_KEY_PASSPHRASE` (`AUD-V101-006`). |
| **Compromised Admin Account** | Abuse `/api/break-glass`, rapid firewall unblocks, excessive ledger deletes | `AdminSessionManager` anomaly detection + ledger audit trail + `revoke_key` | Default password risk on unconfigured hosts (`AUD-V101-001`). |

---

## 5. Independent Release Recommendation

**Status**: **`RELEASE READY WITH DOCUMENTED LIMITATIONS`**

N3XA v1.0.1 is substantially more reliable, accurate, faster, and cryptographically robust than v1.0.0 across all verified Linux, PyO3, ML, CLI, and FIPS 204 ledger paths, and passes 55/55 Rust tests (`54/54 --no-default-features`), 44/44 Python unit & independent evaluation tests (**99.09% precision, 90.83% recall**), and 55/62 (+6 tests over v1.0.0) on the unmodified baseline suite (**100.00% precision, 81.58% recall**).

Before deploying into untrusted or multi-user production hosts (or prior to a broader v1.0.2 hardening patch), operators and maintainers should:
1. Explicitly configure `N3XA_ENV=production`, a strong `N3XA_ADMIN_PASSWORD` (or address `AUD-V101-001` in code), and `N3XA_KEY_PASSPHRASE` (`AUD-V101-006`).
2. Restrict binary permissions (`0750`) if granting `CAP_NET_RAW`/`CAP_NET_ADMIN` (`AUD-V101-003`).
3. Upgrade `jsonwebtoken` to `>= 10.3.0` (`AUD-V101-002`) and run CI `cargo audit` / `pip-audit` / Windows native validation (`AUD-V101-014`).
