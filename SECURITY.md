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
1. **Component affected**: e.g., Rust Core network parser, PyO3 Python ML bridge, Zero-Trust Architecture scorer, Axum REST API / WebSocket, Biological Isolation firewall logic, or Post-Quantum Cryptographic ledger.
2. **Steps to reproduce**: Minimal reproducible example, proof of concept (PoC) script, or packet capture (`.pcap`).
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

Only the latest release candidate and stable minor versions receive security updates:

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | :white_check_mark: |
| < 1.0   | :x:                |

---

## Security Model & Operational Assumptions

### 1. Cryptographic Authentication & JWT Tokens
- Privileged operations (`/api/admin/*`, `/api/quarantine`, `/api/break-glass`) require a valid JSON Web Token signed with HMAC-SHA256 (`HS256`).
- In production, N3XA enforces a strict fail-closed policy: the `N3XA_JWT_SECRET` environment variable must be explicitly defined and have at least 32 characters of high-entropy data. If missing, N3XA refuses to start in production.
- Tokens expire after 1 hour (3600 seconds) and cannot be renewed without re-authentication.

### 2. Post-Quantum Forensic Ledger
- The ledger guarantees append-only immutability using **Dilithium3** (NIST FIPS 204 post-quantum digital signature standard) and a SHA-256 Merkle hash chain.
- Private keys (`n3xa_ledger_key.sec`) are generated locally on first initialization and must be restricted to root/Administrator read permissions. If an adversary gains root filesystem access, the key must be considered compromised.
- Break-glass forensic entries are guaranteed against system crash or power-loss attacks via explicit kernel sync (`File::sync_all()`).

### 3. Biological Quarantine & Network Isolation
- When configured in **IPS mode** (`N3XA_IPS_MODE=true`), N3XA actively injects firewall drop rules to isolate confirmed attacking IPs.
- On Windows systems, this interacts with Windows Defender Firewall (`New-NetFirewallRule`). Administrative privileges are required.
- On Linux systems, this interacts with `nftables` / `iptables`. Root privileges (`CAP_NET_ADMIN`) are required.
- **Fail-Safe Allowlisting**: Biological isolation strictly forbids blocking critical infrastructure: loopback (`127.0.0.1`, `::1`), default gateways, active DNS resolvers, broadcast, and multicast addresses.

### 4. Machine Learning & Detection Boundaries
- The XGBoost and Isolation Forest models evaluate 5-feature flow metadata vectors (Flow Duration, Forward Packets, Backward Packets, Bytes/s, Packets/s).
- **Model Tampering Prevention**: Shipped model artifacts are validated via SHA-256 checksums before deserialization (`joblib.load`). If hash verification fails, N3XA fails closed and halts execution.
- Runtime behavioral tracking maintains bounded temporal sliding windows (300s TTL) with LRU eviction to prevent state-poisoning and memory exhaustion attacks.
- Note that deep application-layer payload attacks (such as SQL injection strings embedded within standard HTTP GET requests) cannot be detected by flow metadata alone and require complementary WAF inspection. See [docs/limitations.md](docs/limitations.md).
