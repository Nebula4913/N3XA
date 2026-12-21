# N3XA Cryptographic Key Management Guide (v1.0.1)

N3XA signs every forensic ledger record with post-quantum digital signatures chained together via SHA-256 hashing (`Hash_N = SHA256(Hash_(N-1) || Payload)`). This document covers algorithm choices, storage layout, initialization, encryption at rest, backup, rotation, revocation, expiration, verification, and disaster recovery.

---

## 1. Signature Algorithms & Standards Conformance

### Active Signing Standard: NIST FIPS 204 `ML-DSA-65`
- **Crate / Implementation**: `fips204` v0.5 (`fips204::ml_dsa_65`). No custom cryptographic primitives are used.
- **Security Parameter Set**: `ML-DSA-65` (NIST Security Category 3, standardized Dilithium3 parameter set in FIPS 204).
- **Randomness**: Key generation uses the OS cryptographically secure PRNG (`fips204::ml_dsa_65::try_keygen`, backed by `getrandom` / OS CSPRNG) and symmetric encryption nonces/salts use `ring::rand::SystemRandom`.
- **Pairwise Consistency Test (PCT)**: Every generated or loaded `ML-DSA-65` keypair is immediately tested with a sign/verify self-check before acceptance.
- **Domain Separation Context**: `N3XA-LEDGER-v1.0.1` (`ml_dsa_65::Ph::SHA256` is not pre-hashed; pure ML-DSA over the canonical payload including `ALG` and `KID` to prevent algorithm-downgrade or key-substitution attacks).
- **Key Identifier (`KID`)**: `mldsa65-<first 16 hex chars of SHA-256(public_key)>`.
- **Ledger Record Format (v1.0.1)**:
  ```text
  <entry_body> | ALG:ML-DSA-65 | KID:<kid> | SIG:<base64_signature>
  ```

### Legacy v1.0.0 Verification Compatibility: `Dilithium3`
- Ledgers created by N3XA v1.0.0 used `pqcrypto-dilithium` pre-standardization `Dilithium3` keys (`n3xa_ledger_key.pub` / `n3xa_ledger_key.sec`) with the legacy format `<entry_body> | SIG:<base64_signature>`.
- N3XA v1.0.1 treats `Dilithium3` strictly as **read-only historical verification compatibility** (gated under Cargo feature `legacy-dilithium3`, enabled by default for smooth upgrades).
- **Automatic Migration**: When v1.0.1 initializes in a directory containing `n3xa_ledger_key.pub`, it registers the legacy key as `Status: Retired` (`KID: legacy-dilithium3-...`), provisions a fresh `ML-DSA-65` active key, and appends a signed `KEY-EVENT | KEY_MIGRATION` ledger entry.
- Historical v1.0.0 entries continue verifying validly alongside new `ML-DSA-65` entries. Building with `cargo build --no-default-features` disables the legacy `pqcrypto-dilithium` dependency while keeping full `ML-DSA-65` operation.

---

## 2. Keystore Layout & File Permissions

By default, key material lives inside `n3xa-core/keys/` and `n3xa-core/n3xa_keystore.json` (or under `N3XA_KEY_DIR`, or `<ledger_parent>` if non-default).

```text
keys/
├── <kid>.pub          # Raw/base64 public key
└── <kid>.sec.enc      # AES-256-GCM JSON envelope when N3XA_KEY_PASSPHRASE is set (POSIX 0600)
                       # (<kid>.sec plaintext key only in dev or explicit opt-in, POSIX 0600)
n3xa_keystore.json     # Keystore manifest tracking KID, algorithm, status, timestamps (POSIX 0600)
```

- Directory permissions on POSIX are enforced as **`0700`**.
- Manifest (`n3xa_keystore.json`), admin credential store (`n3xa_auth.json`), TLS private key (`N3XA_TLS_KEY`), and private PQC keys enforce **`0600` on POSIX** (`O_NOFOLLOW` + owner/parent safety checks).
- **Windows Protected NTFS DACLs**: `n3xa-core/src/security_acl.rs` resolves the process user SID via `OpenProcessToken`/`GetTokenInformation`, builds and applies an explicit protected SDDL DACL (`D:P`, stripping all inherited ACEs via `SetNamedSecurityInfoW` + `PROTECTED_DACL_SECURITY_INFORMATION`, granting `FA` strictly to `SYSTEM`, `Administrators`, and the owning user SID), and readback-verifies ownership and DACL via `GetNamedSecurityInfoW` after write — failing closed if inheritance or permissive principals remain. *(Note: On Linux release hardware, SDDL builder/validator logic was unit-tested cleanly, while live Windows NTFS execution remains unverified at runtime.)*
- **Never commit** `n3xa_keystore.json`, `n3xa_auth.json`, `keys/`, `ledger_archives/`, `*.sec`, or `*.enc` to Git (all are excluded in `.gitignore`).
- Private keys are **never** written to logs, returned over HTTP API endpoints, included in diagnostic output, or included in `PublicKeyExport` JSON bundles.

---

## 3. Private Key Protection at Rest (Production Defaults & Opt-In)

N3XA **defaults to production mode (`N3XA_ENV=production`)** and enforces encrypted private-key storage unless explicitly opted out:

- **Production Encryption (`N3XA_KEY_PASSPHRASE`)**: Setting `N3XA_KEY_PASSPHRASE` (`>= 12` characters) encrypts newly generated `.sec` private keys at rest using **PBKDF2-HMAC-SHA256 (600,000 iterations, random 16-byte salt)** and **AES-256-GCM (random 12-byte nonce, AAD bound to format, `KID`, and algorithm)** via `ring`:

  ```bash
  export N3XA_KEY_PASSPHRASE="replace-with-high-entropy-passphrase"
  ```

- **Fail-Closed Without Passphrase in Production**: Starting N3XA against a new or unencrypted keystore in production without `N3XA_KEY_PASSPHRASE` **refuses to initialize** (`CRITICAL: Production private-key protection requires N3XA_KEY_PASSPHRASE...`).
- **Explicit Opt-In for Unattended / KMS-Isolated Hosts**: Only when external host/disk encryption secures `.sec` files (which are strictly checked to be mode `0600` on every load — any more permissive mode fails closed), administrators may explicitly opt out via:

  ```ini
  N3XA_ALLOW_UNENCRYPTED_KEYS=true
  ```

  *(Or pass `--allow-unencrypted-keys` during `./n3xa init`.)* Never set `N3XA_KEY_PASSPHRASE` in source code, command-line arguments, Git-tracked files, or world-readable `.env` files.
- **Migration From Earlier Unencrypted Keys**: Re-initialize or run `./n3xa keys rotate` with `N3XA_KEY_PASSPHRASE` exported, then run `./n3xa keys revoke <old-kid>` to zero and delete any old unencrypted `.sec` material. Starting N3XA against an encrypted keystore without the matching `N3XA_KEY_PASSPHRASE` **fails closed** cleanly without overwriting existing keys.

---

## 4. Day-to-Day Lifecycle Commands

Using the compiled CLI (`./n3xa` on Linux or `n3xa.bat` on Windows):

### Initialize & Inspect Keystore
Starting N3XA (`./n3xa start`) or running `keys status` automatically initializes the keystore if absent:
```bash
./n3xa keys status
# Optional custom ledger path:
./n3xa keys status --ledger /var/lib/n3xa/ledger.log
```

### Export Public Key (Safe to Share / Archive)
Exports a `N3XA-PUBKEY-v1` JSON document containing `kid`, `algorithm`, `status`, timestamps, SHA-256 fingerprint, and `public_key_b64` — **never secret material**:
```bash
./n3xa keys export > trusted_n3xa_pubkey.json
./n3xa keys export --kid mldsa65-2d0cd28e474ea6c9
```

### Key Rotation
Generates a fresh `ML-DSA-65` keypair, marks the previous active key as `Retired` (keeping its public key for historical ledger verification), sets a new 90-day default validity (`expires_at_ms`), and logs a signed `KEY_ROTATION` entry in `ledger.log`:
```bash
./n3xa keys rotate --reason "scheduled-90d-rotation"
```

### Key Revocation (Compromise Response)
If a key may have been exposed:
1. Run:
   ```bash
   ./n3xa keys revoke <KID> --reason "host-compromise-response"
   ```
2. If `<KID>` is currently active, N3XA **automatically rotates** to a fresh `ML-DSA-65` key first to maintain continuous audit logging, zeroes and deletes `<KID>.sec` from disk, marks `<KID>` as `Revoked` in `n3xa_keystore.json`, and appends a signed `KEY_REVOCATION` ledger entry.
3. Note: Because historical signatures created prior to revocation remain recorded in the immutable hash chain, ledger verification classifies entries signed by a revoked key distinctly (`InvalidKeyRevoked`) so investigators can identify all potentially suspect records cleanly without silently discarding the chain.

### Expiration
- Newly minted `ML-DSA-65` keys carry an expiration timestamp (**90 days** by default).
- If an active key reaches expiration, signing fails closed with a clear operator prompt requiring key rotation before signing resumes.

---

## 5. Full Ledger Audit Verification & Authenticated Archival

Run independent verification of both **SHA-256 hash-chain continuity** and **every post-quantum digital signature** (`ML-DSA-65` and legacy `Dilithium3`):

```bash
./n3xa ledger verify
# Include all archived segments and detached ML-DSA-65 archive manifests:
./n3xa ledger verify --all-archives
# Manually seal & archive the active ledger segment into ledger_archives/:
./n3xa ledger archive --reason "monthly-rotation"
```

Setting `N3XA_LEDGER_MAX_BYTES` (default `52428800` / 50 MiB, `0` disables automatic rotation) rotates full active ledgers cleanly without truncating or invalidating history:
1. Appends a hash-chained `LEDGER_ARCHIVE_SEAL` entry recording entry count and closing root hash.
2. Moves the sealed segment into `ledger_archives/ledger-<ts>.log` and writes a detached `ML-DSA-65`-signed `.manifest.json` (`context = "N3XA-ARCHIVE-v1.0.1"`) binding `segment_sha256`, `closing_root_hash`, `prev_archive_sha256`, and `entry_count`.
3. Initializes the fresh active ledger with `LEDGER_ARCHIVE_CHECKPOINT` linking back to the archived segment's SHA-256 and closing root.

Sample `ledger verify` output:
```json
{
  "total_entries": 24,
  "valid_entries": 24,
  "tampered_entries": 0,
  "unsigned_entries": 0,
  "chain_intact": true,
  "failure_line": null,
  "failure_reason": null
}
```

Verification fails closed if any line is truncated, modified, unparseable, stripped of its `SIG:`/`ALG:`/`KID:` metadata, or breaks the previous SHA-256 chain hash.

---

## 6. Backup & Disaster Recovery

1. **Back up safely offline**: Encrypt and archive `n3xa_keystore.json`, `keys/`, and `ledger.log` together to offline backup storage. Keep your `N3XA_KEY_PASSPHRASE` in a separate password/KMS vault.
2. **Public verifier distribution**: Distribute `./n3xa keys export` JSON files to SIEMs or verification hosts so auditors can verify `ledger.log` copies without ever possessing `.sec` private keys.
3. **Corruption handling**: If `n3xa_keystore.json` is truncated or corrupted, `MerkleTreeLedger::try_new` **refuses to start or overwrite keys**. Restore `n3xa_keystore.json` and `keys/` from backup before restarting.
4. **Suspected compromise**: Rotate or revoke the affected KID immediately, issue a new `N3XA_KEY_PASSPHRASE`, and inspect `./n3xa ledger verify` on your last immutable backup snapshot.
