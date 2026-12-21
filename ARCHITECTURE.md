# N3XA System Architecture (v1.0.1)

N3XA (Next-Generation Autonomous Threat Detection & Defense Mesh) combines Rust packet capture, flow/L7 telemetry aggregation, PyO3 embedded Python ML inference, multi-window behavioral correlation, Zero Trust scoring, CVSS decisioning, OS firewall isolation, and a FIPS 204 ML-DSA-65 cryptographic ledger.

---

## Architectural Overview

```text
               +---------------------------------------------------------------+
               |       Raw Network Packets (Linux libpcap / Windows Npcap)     |
               +---------------------------------------------------------------+
                                               |
                                               v
               +---------------------------------------------------------------+
               |          Linktype-Aware Capture Parser (src/capture.rs)       |
               |   Ethernet / Linux SLL / SLL2 / Null-Loopback / Raw IPv4/6    |
               |   Extracts L3/L4 headers, TCP flags & <=512B L7 payload sample |
               +---------------------------------------------------------------+
                                               |
                                               v
               +---------------------------------------------------------------+
               |   Bounded Flow Aggregator & Telemetry Engine (src/flow.rs)    |
               |   - 50k max active flows + background idle-timeout pruning    |
               |   - Welford intra-flow IAT CV, packet len bounds, TCP flags   |
               |   - Cleartext HTTP SQLi / XSS / incomplete header inspection  |
               +---------------------------------------------------------------+
                                               |
                        +----------------------+----------------------+
                        |                                             |
                        v                                             v
  +---------------------------------------+     +---------------------------------------+
  |     Zero-Trust Scorer (src/zta.rs)    |     | PyO3 0.29 Embedded ML (src/brain.rs)  |
  |   - IPv4/IPv6 CIDR & Loopback Context |     | - Privileged AT_SECURE hardening      |
  |   - Service Port Risk Weighting       |     | - SHA-256 Safe JSON XGBoost + IF      |
  +---------------------------------------+     | - Declarative Rules (rules.rs + Py)   |
                        |                       +---------------------------------------+
                        |                                             |
                        +----------------------+----------------------+
                                               |
                                               v
               +---------------------------------------------------------------+
               |          Hybrid Decision & VQS Engine (vqs.rs / decision.rs)  |
               |   - CVSS v3.1 Severity + Classifier Certainty Weighting       |
               |   - Fail-safe IPS Eligibility & Incident Persistence          |
               +---------------------------------------------------------------+
                                               |
                        +----------------------+----------------------+
                        |                                             |
                        v                                             v
  +---------------------------------------+     +---------------------------------------+
  |   Host Isolation (bio_isolation.rs)   |     | Cryptographic Ledger (src/ledger.rs)  |
  | - Linux nftables / iptables & Win Net |     | - FIPS 204 ML-DSA-65 + Context Tag    |
  | - Gateway / DNS / Loopback Allowlist  |     | - Legacy Dilithium3 Verify Compat     |
  +---------------------------------------+     | - 0700/0600 + AES-256-GCM Keystore    |
                        |                       | - SHA-256 Hash Chain + fsync Audit    |
                        |                       +---------------------------------------+
                        |                                             |
                        +----------------------+----------------------+
                                               |
                                               v
  +-------------------------------------------------------------------------------+
  |                Authenticated Axum REST API & SOC UI (src/server.rs)            |
  |   - 127.0.0.1:5000 default; Mandatory TLS for non-loopback / prod exposure    |
  |   - Argon2id + session_generation revocation + HS256 JWT + trusted proxies    |
  |   - Public /api/health & / ; Auth Required for /api/stats, /api/alerts, /api/rules/* |
  +-------------------------------------------------------------------------------+
```

---

## Core Pipeline Subsystems

### 1. Ingestion & Packet Capture (`n3xa-core/src/capture.rs`)

- Uses `pcap` crate (Linux `libpcap`, Windows `Npcap`).
- Handles Ethernet (`DLT_EN10MB`), Linux Cooked Capture (`DLT_LINUX_SLL` v1, `DLT_LINUX_SLL2`), raw IPv4/IPv6 (`DLT_RAW`), and loopback (`DLT_NULL`, `DLT_LOOP`), prioritizing non-loopback `any` on Linux unless `N3XA_INTERFACE` overrides. Traverses standard IPv6 extension headers (`Hop-by-Hop`, `Routing`, `Fragment`, `Destination Options`, max 8 hops) to inspect underlying TCP/UDP L4 headers.
- Extracts source/dest IPs, ports, protocol, TCP control flags (`FIN`, `SYN`, `RST`, `PSH`, `ACK`), and up to `max_payload_inspect_bytes` (default `512` B) of TCP payload for cleartext L7 heuristics.
- Truncated or malformed headers return `None` without panicking; missing `CAP_NET_RAW` logs exact least-privilege `setcap` guidance while leaving API/ML diagnostics functional.

### 2. Bounded Flow Aggregation & Telemetry (`n3xa-core/src/flow.rs`)

- Aggregates bidirectional flows keyed by normalized 5-tuple `(src_ip, dst_ip, src_port, dst_port, proto)`.
- Bounds memory at **50,000 active flows**, evicting oldest idle flows when saturated, and runs periodic background `prune_expired_flows()` sweeps so stalled slow-rate flows still flush even on quiet links.
- Computes:
  - Standard L3/L4 aggregates (`Flow Duration`, forward/backward packet counts, bytes/s, packets/s).
  - TCP flags (`Syn Only Count`, `Ack Count`, `Syn Count`, `Fin Count`, `Rst Count`, `Psh Count`).
  - Online Welford intra-flow packet inter-arrival variance (`IAT Count`, `IAT Mean`, `IAT CV`).
  - Configurable linear-time ASCII `%XX`/`+` URL decoding and cleartext HTTP pattern matching driven by `[telemetry]` settings in `default_rules.toml` (`Http SQLi Score`, `Http XSS Score`, `Http Incomplete Headers`).

### 3. PyO3 0.29 Embedded Runtime, Safe ML & Declarative Rules (`src/brain.rs`, `src/rules.rs`, `python/rule_engine.py`, `python/brain.py`)

- **Privilege-Hardened Runtime Discovery**: Inspects `/proc/self/auxv` (`AT_SECURE`) and `/proc/self/status` (`Uid`/`Gid`/`CapPrm`/`CapEff`) without unsafe FFI; under privileged execution, strips untrusted `N3XA_PYTHON_DIR`, `PYTHONPATH`, `PYTHONHOME`, and `N3XA_RULES_FILE` overrides, skips CWD, and rejects group/world-writable Python directories (`go-w`). Validates CPython `major.minor` ABI against `pyvenv.cfg` and invokes `site.addsitedir`.
- **Fail-Closed Initialization**: Refuses to silently degrade to dummy simulation rules if required Python packages are missing or model/rule checksums fail.
- **Pickle-Free JSON Models**: Loads `n3xa_v101_xgb_model.json` via `xgb.Booster.inplace_predict`, `n3xa_v101_if_model.json` via pure-NumPy tree traversal (`_IsolationForestJsonModel`), and UTF-8 cleaned `n3xa_v101_labels.json`.
- **Declarative Rule Engine**: Both Rust (`src/rules.rs`) and standalone Python (`python/rule_engine.py` via native `n3xa_core::verify_signed_ruleset_py`) parse, schema-validate (`schema_version = "1.0"`, closed-enum fields/operators, zero `eval`), canonicalize UTF-8 LF bytes, and verify SHA-256 (unless `N3XA_REQUIRE_SIGNED_RULES=true`) or detached FIPS 204 `ML-DSA-65` `.sig.json` signatures (`context = "N3XA-RULE-v1.0.1"`), protect mandatory safety controls (`SAFE-INFRA-*`, `ML-SAFEGUARD-DOWNSTREAM-004`), and output structured 4-state verdicts (`MALICIOUS`, `SUSPICIOUS`, `INSUFFICIENT_EVIDENCE`, `BENIGN`) with explicit rule/ML attribution (`detectionMethod`). See [docs/detection-rules.md](docs/detection-rules.md).

### 4. Multi-Window Behavioral Correlation (`BehavioralAutoencoder`, `SourceRiskTracker`)

- Maintains thread-safe, source-isolated state bounded to **300-second TTL** and **1,000-source LRU capacity**.
- Correlates across multiple flows per source IP:
  - Port scans across 60s/300s windows (immune to pre-padding/interleaving of benign port 443 traffic).
  - Concurrent slow-rate HTTP connections (`DoS slowloris` campaign detection).
  - Multi-flow zero-ACK SYN bursts (`DDoS` campaign detection).
  - Intra-flow and multi-flow C2 beaconing (`CV <= 0.28`, distinguishing low-volume periodic C2 from benign bulk/cloud polling).
- `SourceRiskTracker` tracks distinct attack stage transitions per IP for multi-stage APT escalation.

### 5. Decision Engine & Host Isolation (`vqs.rs`, `decision.rs`, `bio_isolation.rs`)

- Combines XGBoost certainty, Isolation Forest outlier signal, behavioral error, Zero-Trust score (`zta.rs`), and Variational Quantum Simulator score (`vqs.rs`) into NIST CVSS v3.1 severity confidence.
- The main runtime loop drops shared `RwLock` locks **before** executing blocking host firewall subprocesses (`bio_isolation.rs`):
  - **Linux**: Atomic set insertion via `nftables` with configurable automatic expiry timeout (`N3XA_BLOCKLIST_TTL_SECS`, default `3600` s) and `iptables`/`ip6tables` fallback; local `blocked_ips.json` persistence uses mutex serialization + atomic temp rename capped at `10,000` entries. Returns `Ok(false)` honestly if privileges are insufficient unless `N3XA_DRY_RUN_FIREWALL=true`.
  - **Windows**: PowerShell `New-NetFirewallRule` (preserved by inspection).
  - **Infrastructure Allowlist**: Validates strict `IpAddr` parsing and protects loopback, private gateways, DNS resolvers, link-local `169.254.0.0/16` / `fe80::/10`, broadcast, multicast, and self-IPs.

### 6. Cryptographic Ledger, Platform ACLs & Key Management (`src/ledger.rs`, `src/security_acl.rs`)

- Signs every security, break-glass, rule-update, admin-credential, and key-lifecycle entry using **NIST FIPS 204 `ML-DSA-65`** (`fips204`) chained via `SHA-256(prev_hash || canonical_payload)`. Legacy v1.0.0 `Dilithium3` verification runs strictly read-only with `avx2` disabled (`default-features = false, features = ["std"]`).
- Production defaults require `N3XA_KEY_PASSPHRASE` (`>= 12` chars) for `PBKDF2-HMAC-SHA256` + `AES-256-GCM` private-key encryption unless `N3XA_ALLOW_UNENCRYPTED_KEYS=true` is explicitly opted into. Fails closed on permissive private-key permissions (`0600` Unix / protected owner-only NTFS `D:P` DACLs on Windows via `security_acl.rs`), supports cryptographically sealed ledger segment archival (`ledger_archives/` + `LEDGER_ARCHIVE_SEAL` / `.manifest.json` / `LEDGER_ARCHIVE_CHECKPOINT`), uses progressive backward tail expansion for restart recovery, and decrements valid counts accurately on chain breaks. See [docs/key-management.md](docs/key-management.md).

### 7. Authenticated SOC API, Mandatory TLS & Reverse-Proxy Deployment (`src/server.rs`, `src/auth.rs`, `src/admin_session.rs`, `src/safe_log.rs`)

- Native TLS (`tokio-rustls` + `rustls` backed by pure-Rust `ring`) is mandatory on all non-loopback bindings (`0.0.0.0`, LAN IPs) and in `N3XA_ENV=production` unless `N3XA_ALLOW_LOOPBACK_HTTP=true` is explicitly enabled strictly for loopback listeners (e.g., behind a local TLS-terminating Nginx/Caddy/Envoy reverse proxy).
- **Reverse-Proxy Requirements**: Bind N3XA to `127.0.0.1:5000`, terminate public HTTPS at the reverse proxy (`proxy_pass http://127.0.0.1:5000`), and set `N3XA_TRUSTED_PROXIES=127.0.0.1` so `X-Forwarded-For` / `X-Real-IP` are honored exclusively from verified proxy hops (evaluated right-to-left) and ignored completely from arbitrary peers.
- **Immediate Session Revocation**: `Claims.auth_gen` binds JWTs and active `AdminSessionManager` entries to the persistent `session_generation` counter in `n3xa_auth.json`. Changing passwords (`POST /api/admin/change-password` or `./n3xa admin set-password`) invalidates every active token immediately and persistently across daemon restarts.
- **Bounded Symlink-Safe Logging (`safe_log.rs`, `n3xa_cli.py`)**: `n3xa_security.log` and `n3xa_daemon.log` enforce mutex serialization, `O_NOFOLLOW` open/append, parent-directory safety validation, and configurable size/file caps (`10 MiB x 5` backups by default). `alerts_history.json` uses mutex + `O_NOFOLLOW` atomic writes. `SIGINT`/`SIGTERM` trigger graceful shutdown.
