//! Append-only forensic ledger with SHA-256 hash chaining and NIST FIPS 204
//! ML-DSA-65 post-quantum digital signatures (with legacy Dilithium3 read-only
//! verification compatibility).
//!
//! Signature & Ledger Formats:
//!   - v1.0.1 ML-DSA-65:
//!     `<entry_body> | ALG:ML-DSA-65 | KID:<kid> | SIG:<base64_sig>`
//!     Notice `ALG` and `KID` are covered by the detached signature (with
//!     domain-separation context `N3XA-LEDGER-v1.0.1`) to prevent downgrade or
//!     key-substitution attacks.
//!   - v1.0.0 Legacy Dilithium3 (read-only verification compatibility):
//!     `<entry_body> | SIG:<base64_sig>`
//!   - Pre-PQC Unsigned (legacy):
//!     `<entry_body>`
//!
//! Key Management Lifecycle:
//!   - Cryptographically secure OS RNG (`fips204::ml_dsa_65::try_keygen` &
//!     `ring::rand::SystemRandom`).
//!   - Pairwise consistency test (PCT) on every key generation and load.
//!   - Restrictive filesystem permissions (`0700` dir, `0600` secret key files).
//!   - Optional AES-256-GCM + PBKDF2-HMAC-SHA256 (600,000 rounds) encrypted
//!     private key storage via `N3XA_KEY_PASSPHRASE`.
//!   - Key identifiers (`KID`), rotation, revocation, expiration, public key
//!     export, and fail-closed corruption handling.

use base64::Engine;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use pyo3::prelude::*;
use ring::aead::{self, Aad, BoundKey, Nonce, NonceSequence, OpeningKey, SealingKey, UnboundKey};
use ring::error::Unspecified;
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::{Mutex as StdMutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

use crate::security_acl::{
    ensure_secure_dir, open_no_follow_append, validate_parent_dir_safe,
    verify_secret_file_permissions, write_restricted_atomic,
};

#[cfg(feature = "legacy-dilithium3")]
use pqcrypto_dilithium::dilithium3;
#[cfg(feature = "legacy-dilithium3")]
use pqcrypto_traits::sign::{
    DetachedSignature as PqDetachedSigTrait, PublicKey as PqPublicKeyTrait,
};

/// FIPS 204 domain-separation context string for ledger entries.
const LEDGER_SIG_CONTEXT: &[u8] = b"N3XA-LEDGER-v1.0.1";
/// FIPS 204 domain-separation context string for detached ruleset signatures.
const RULE_SIG_CONTEXT: &[u8] = b"N3XA-RULE-v1.0.1";
/// FIPS 204 domain-separation context string for archived ledger segment manifests.
const LEDGER_ARCHIVE_CONTEXT: &[u8] = b"N3XA-ARCHIVE-v1.0.1";
/// Default ledger size threshold (50 MiB) before cryptographically sealed archival.
const DEFAULT_LEDGER_MAX_BYTES: u64 = 50 * 1024 * 1024;
/// Subdirectory holding cryptographically sealed archived ledger segments.
const LEDGER_ARCHIVES_SUBDIR: &str = "ledger_archives";
static LEDGER_DISK_LOCK: OnceLock<StdMutex<()>> = OnceLock::new();
/// Fixed challenge used during pairwise consistency testing (PCT).
const PCT_CHALLENGE: &[u8] = b"N3XA-KEY-PCT-CHALLENGE-v1";
/// PBKDF2 iteration count for encrypted private key storage.
const PBKDF2_ITERATIONS: u32 = 600_000;
/// Default active key lifetime (days) before rotation is required.
const DEFAULT_KEY_TTL_DAYS: u64 = 90;
/// Keystore manifest filename.
const KEYSTORE_FILENAME: &str = "n3xa_keystore.json";
/// Subdirectory holding individual public/private key material.
const KEYS_SUBDIR: &str = "keys";

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Sanitize and bound user-controlled strings written to the line-delimited ledger to
/// prevent log injection, field delimiter spoofing (CWE-117), and unbounded tail lines.
fn sanitize_ledger_field(input: &str) -> String {
    let cleaned: String = input
        .chars()
        .map(|c| match c {
            '\r' | '\n' | '\0' => ' ',
            '|' => '/',
            c if c.is_control() => ' ',
            _ => c,
        })
        .take(1024)
        .collect();
    cleaned.trim().to_string()
}

/// Single-use nonce sequence for `ring::aead` seal/open operations.
struct OneShotNonce(Option<[u8; aead::NONCE_LEN]>);

impl NonceSequence for OneShotNonce {
    fn advance(&mut self) -> Result<Nonce, Unspecified> {
        self.0
            .take()
            .map(Nonce::assume_unique_for_key)
            .ok_or(Unspecified)
    }
}

/// Supported signature algorithms in the N3XA keystore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureAlgorithm {
    /// NIST FIPS 204 ML-DSA-65 (Security Category 3).
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
    /// Pre-standardization Round 3 Dilithium3 (legacy read-only verification).
    #[serde(rename = "LegacyDilithium3")]
    LegacyDilithium3,
}

impl SignatureAlgorithm {
    pub fn as_str(&self) -> &'static str {
        match self {
            SignatureAlgorithm::MlDsa65 => "ML-DSA-65",
            SignatureAlgorithm::LegacyDilithium3 => "LegacyDilithium3",
        }
    }
}

/// Key lifecycle state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyStatus {
    Active,
    Retired,
    Revoked,
    Expired,
}

/// Metadata stored per key in `n3xa_keystore.json` (never holds private key bytes).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyRecord {
    pub kid: String,
    pub algorithm: SignatureAlgorithm,
    pub status: KeyStatus,
    pub created_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub retired_at_ms: Option<u64>,
    pub revoked_at_ms: Option<u64>,
    pub revocation_reason: Option<String>,
    pub public_key_b64: String,
    pub sha256_fingerprint: String,
    pub secret_key_file: Option<String>,
    pub encrypted: bool,
}

/// Persistent public key store manifest (`n3xa_keystore.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeystoreManifest {
    pub version: String,
    pub active_kid: Option<String>,
    pub keys: Vec<KeyRecord>,
}

/// Encrypted secret key envelope stored on disk when `N3XA_KEY_PASSPHRASE` is set.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct EncryptedKeyEnvelope {
    format: String,
    algorithm: SignatureAlgorithm,
    kid: String,
    kdf: String,
    iterations: u32,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

/// Safe public key export bundle (contains zero private key material).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicKeyExport {
    pub format: String,
    pub kid: String,
    pub algorithm: SignatureAlgorithm,
    pub status: KeyStatus,
    pub created_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub sha256_fingerprint: String,
    pub public_key_b64: String,
}

/// Result of verifying a single ledger entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyResult {
    /// Signature present and passes FIPS 204 ML-DSA-65 verification with an active/valid key.
    Valid,
    /// Signature verified against a retired/historical key (valid at time of signing).
    ValidRetiredKey,
    /// Historical v1.0.0 entry verified via legacy Dilithium3 compatibility verifier.
    ValidLegacyDilithium3,
    /// Signature verified cryptographically, but the key is revoked (flagged with timing).
    RevokedKey { signed_after_revocation: bool },
    /// Signature verified cryptographically, but the key was expired at signing time.
    ExpiredKeyAtSigning,
    /// No signature — old entry written before PQC was added.
    LegacyUnsigned,
    /// Entry signed with legacy Dilithium3, but binary was built without `legacy-dilithium3`.
    UnsupportedLegacyAlgorithm,
    /// Entry references a Key ID not present in the keystore.
    UnknownKey(String),
    /// Signature present or malformed, and cryptographic verification failed.
    TamperedSignature,
}

impl VerifyResult {
    pub fn is_cryptographically_valid(&self) -> bool {
        matches!(
            self,
            VerifyResult::Valid
                | VerifyResult::ValidRetiredKey
                | VerifyResult::ValidLegacyDilithium3
        )
    }

    pub fn status_label(&self) -> &'static str {
        match self {
            VerifyResult::Valid => "valid",
            VerifyResult::ValidRetiredKey => "valid_retired_key",
            VerifyResult::ValidLegacyDilithium3 => "valid_legacy_dilithium3",
            VerifyResult::RevokedKey {
                signed_after_revocation: true,
            } => "revoked_key_violation",
            VerifyResult::RevokedKey {
                signed_after_revocation: false,
            } => "valid_before_revocation",
            VerifyResult::ExpiredKeyAtSigning => "expired_key_violation",
            VerifyResult::LegacyUnsigned => "legacy_unsigned",
            VerifyResult::UnsupportedLegacyAlgorithm => "unsupported_legacy",
            VerifyResult::UnknownKey(_) => "unknown_key",
            VerifyResult::TamperedSignature => "tampered",
        }
    }
}

/// Info about a single ledger entry, for API responses.
#[derive(serde::Serialize, Clone)]
pub struct LedgerEntryInfo {
    pub line_number: usize,
    pub content: String,
    pub status: String,
    pub is_break_glass: bool,
}

/// Detailed result of full ledger audit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerAuditReport {
    pub total_entries: usize,
    pub valid_entries: usize,
    pub tampered_entries: usize,
    pub unsigned_entries: usize,
    pub chain_intact: bool,
    pub failure_line: Option<usize>,
    pub failure_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerArchiveManifest {
    pub format: String,
    pub archive_filename: String,
    pub segment_sha256: String,
    pub closing_root_hash: String,
    pub prev_archive_sha256: Option<String>,
    pub entry_count: usize,
    pub created_at_ms: u64,
    pub kid: String,
    pub algorithm: String,
    pub context: String,
    pub signature_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveChainAuditReport {
    pub active_report: LedgerAuditReport,
    pub archive_count: usize,
    pub archived_entries_total: usize,
    pub all_archives_intact: bool,
    pub chain_intact: bool,
    pub failure_reason: Option<String>,
}

#[pyclass]
pub struct MerkleTreeLedger {
    file_path: String,
    key_dir: PathBuf,
    current_root_hash: String,
    manifest: KeystoreManifest,
    active_kid: String,
    signing_pk: ml_dsa_65::PublicKey,
    signing_sk: ml_dsa_65::PrivateKey,
}

// ---------------------------------------------------------------------------
// Keystore, Permissions, Encryption & Validation Helpers
// ---------------------------------------------------------------------------

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

fn compute_kid(alg: &SignatureAlgorithm, pk_bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"N3XA-KID-v1:");
    hasher.update(alg.as_str().as_bytes());
    hasher.update(b":");
    hasher.update(pk_bytes);
    let digest = format!("{:x}", hasher.finalize());
    let prefix = match alg {
        SignatureAlgorithm::MlDsa65 => "mldsa65",
        SignatureAlgorithm::LegacyDilithium3 => "legacy-dil3",
    };
    format!("{}-{}", prefix, &digest[..16])
}

fn write_atomic_file(
    path: &Path,
    data: &[u8],
    secret: bool,
    secure_parent: bool,
) -> Result<(), String> {
    write_restricted_atomic(path, data, secret, secure_parent)
}

fn check_secret_file_permissions(path: &Path) -> Result<(), String> {
    verify_secret_file_permissions(path)
}

fn derive_kek(passphrase: &str, salt: &[u8], iterations: u32) -> Zeroizing<[u8; 32]> {
    let mut kek = Zeroizing::new([0u8; 32]);
    let iter = NonZeroU32::new(iterations.max(100_000)).unwrap();
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iter,
        salt,
        passphrase.as_bytes(),
        kek.as_mut(),
    );
    kek
}

fn encrypt_secret_key(
    kid: &str,
    alg: &SignatureAlgorithm,
    sk_bytes: &[u8],
    passphrase: &str,
) -> Result<Vec<u8>, String> {
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; aead::NONCE_LEN];
    rng.fill(&mut salt)
        .map_err(|_| "CSPRNG failed generating key salt".to_string())?;
    rng.fill(&mut nonce_bytes)
        .map_err(|_| "CSPRNG failed generating AES-GCM nonce".to_string())?;

    let kek = derive_kek(passphrase, &salt, PBKDF2_ITERATIONS);
    let unbound = UnboundKey::new(&aead::AES_256_GCM, kek.as_ref())
        .map_err(|_| "Failed to initialize AES-256-GCM key".to_string())?;
    let mut sealing_key = SealingKey::new(unbound, OneShotNonce(Some(nonce_bytes)));

    let aad_str = format!("N3XA-KEY-v1|{}|{}", kid, alg.as_str());
    let mut in_out = Zeroizing::new(sk_bytes.to_vec());
    sealing_key
        .seal_in_place_append_tag(Aad::from(aad_str.as_bytes()), &mut *in_out)
        .map_err(|_| "AES-256-GCM encryption failed".to_string())?;

    let b64 = base64::engine::general_purpose::STANDARD;
    let envelope = EncryptedKeyEnvelope {
        format: String::from("N3XA-ENC-KEY-v1"),
        algorithm: alg.clone(),
        kid: kid.to_string(),
        kdf: String::from("PBKDF2-HMAC-SHA256"),
        iterations: PBKDF2_ITERATIONS,
        salt_b64: b64.encode(salt),
        nonce_b64: b64.encode(nonce_bytes),
        ciphertext_b64: b64.encode(in_out.as_slice()),
    };

    serde_json::to_vec_pretty(&envelope)
        .map_err(|e| format!("Failed to serialize encrypted key envelope: {}", e))
}

fn decrypt_secret_key(
    envelope_bytes: &[u8],
    expected_kid: &str,
    passphrase: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let envelope: EncryptedKeyEnvelope = serde_json::from_slice(envelope_bytes)
        .map_err(|e| format!("Corrupted encrypted key envelope: {}", e))?;

    if envelope.format != "N3XA-ENC-KEY-v1" || envelope.kid != expected_kid {
        return Err("Encrypted key envelope format or KID mismatch".to_string());
    }

    let b64 = base64::engine::general_purpose::STANDARD;
    let salt = b64
        .decode(envelope.salt_b64.trim())
        .map_err(|_| "Invalid base64 salt in key envelope".to_string())?;
    let nonce_vec = b64
        .decode(envelope.nonce_b64.trim())
        .map_err(|_| "Invalid base64 nonce in key envelope".to_string())?;
    let nonce_bytes: [u8; aead::NONCE_LEN] = nonce_vec
        .try_into()
        .map_err(|_| "Invalid AES-GCM nonce length".to_string())?;
    let mut ciphertext = Zeroizing::new(
        b64.decode(envelope.ciphertext_b64.trim())
            .map_err(|_| "Invalid base64 ciphertext in key envelope".to_string())?,
    );

    let kek = derive_kek(passphrase, &salt, envelope.iterations);
    let unbound = UnboundKey::new(&aead::AES_256_GCM, kek.as_ref())
        .map_err(|_| "Failed to initialize AES-256-GCM decryption key".to_string())?;
    let mut opening_key = OpeningKey::new(unbound, OneShotNonce(Some(nonce_bytes)));
    let aad_str = format!(
        "N3XA-KEY-v1|{}|{}",
        envelope.kid,
        envelope.algorithm.as_str()
    );

    let plaintext = opening_key
        .open_in_place(Aad::from(aad_str.as_bytes()), &mut ciphertext)
        .map_err(|_| {
            "Failed to decrypt private key (wrong N3XA_KEY_PASSPHRASE or tampered key file)"
                .to_string()
        })?;

    Ok(Zeroizing::new(plaintext.to_vec()))
}

fn validate_mldsa65_keypair(
    pk: &ml_dsa_65::PublicKey,
    sk: &ml_dsa_65::PrivateKey,
) -> Result<(), String> {
    let pk_bytes = pk.clone().into_bytes();
    let derived_pk_bytes = sk.get_public_key().into_bytes();
    if pk_bytes != derived_pk_bytes {
        return Err(
            "Pairwise key validation failed: private key does not match public key".to_string(),
        );
    }
    let sig = sk
        .try_sign(PCT_CHALLENGE, LEDGER_SIG_CONTEXT)
        .map_err(|e| format!("Pairwise consistency signing failed: {}", e))?;
    if !pk.verify(PCT_CHALLENGE, &sig, LEDGER_SIG_CONTEXT) {
        return Err("Pairwise consistency verification failed for ML-DSA-65 keypair".to_string());
    }
    Ok(())
}

fn generate_mldsa65_record_and_persist(
    key_dir: &Path,
) -> Result<(KeyRecord, ml_dsa_65::PublicKey, ml_dsa_65::PrivateKey), String> {
    let (pk, sk) = ml_dsa_65::try_keygen()
        .map_err(|e| format!("FIPS 204 ML-DSA-65 CSPRNG key generation failed: {}", e))?;
    validate_mldsa65_keypair(&pk, &sk)?;

    let pk_bytes = pk.clone().into_bytes();
    let sk_bytes = Zeroizing::new(sk.clone().into_bytes());
    let kid = compute_kid(&SignatureAlgorithm::MlDsa65, &pk_bytes);
    let fingerprint = sha256_hex(&pk_bytes);
    let b64 = base64::engine::general_purpose::STANDARD;
    let pk_b64 = b64.encode(pk_bytes);

    let keys_dir = key_dir.join(KEYS_SUBDIR);
    ensure_secure_dir(&keys_dir)?;

    let pub_path = keys_dir.join(format!("{}.pub", kid));
    write_atomic_file(&pub_path, &pk_bytes, false, true)?;

    let passphrase = std::env::var("N3XA_KEY_PASSPHRASE")
        .ok()
        .map(|p| Zeroizing::new(p.trim().to_string()))
        .filter(|p| !p.is_empty());

    let env_mode = std::env::var("N3XA_ENV").unwrap_or_else(|_| "production".to_string());
    let allow_unencrypted = std::env::var("N3XA_ALLOW_UNENCRYPTED_KEYS")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);

    let (sec_filename, encrypted) = if let Some(ref pass) = passphrase {
        if pass.len() < 12 && env_mode != "development" {
            return Err(
                "CRITICAL: N3XA_KEY_PASSPHRASE must be at least 12 characters in production."
                    .to_string(),
            );
        }
        let enc_bytes = encrypt_secret_key(
            &kid,
            &SignatureAlgorithm::MlDsa65,
            sk_bytes.as_slice(),
            pass,
        )?;
        let fname = format!("{}.sec.enc", kid);
        write_atomic_file(&keys_dir.join(&fname), &enc_bytes, true, true)?;
        (fname, true)
    } else if env_mode == "development" {
        eprintln!(
            "[⚠️] DEVELOPMENT MODE: Storing UNENCRYPTED ML-DSA-65 private key '{}' with 0600 permissions. Set N3XA_KEY_PASSPHRASE for AES-256-GCM encryption.",
            kid
        );
        let fname = format!("{}.sec", kid);
        write_atomic_file(&keys_dir.join(&fname), sk_bytes.as_slice(), true, true)?;
        (fname, false)
    } else if allow_unencrypted {
        eprintln!(
            "[⚠️] EXPLICIT OPT-IN: Storing UNENCRYPTED ML-DSA-65 private key '{}' (N3XA_ALLOW_UNENCRYPTED_KEYS=true). Consider enabling N3XA_KEY_PASSPHRASE.",
            kid
        );
        let fname = format!("{}.sec", kid);
        write_atomic_file(&keys_dir.join(&fname), sk_bytes.as_slice(), true, true)?;
        (fname, false)
    } else {
        return Err(
            "CRITICAL: Production private-key protection requires N3XA_KEY_PASSPHRASE (>= 12 chars) for AES-256-GCM encryption at rest, or explicit opt-in N3XA_ALLOW_UNENCRYPTED_KEYS=true."
                .to_string(),
        );
    };

    let ttl_days = std::env::var("N3XA_KEY_TTL_DAYS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&d| d > 0)
        .unwrap_or(DEFAULT_KEY_TTL_DAYS);
    let created = now_millis();
    let expires = created.saturating_add(ttl_days.saturating_mul(86_400_000));

    let record = KeyRecord {
        kid,
        algorithm: SignatureAlgorithm::MlDsa65,
        status: KeyStatus::Active,
        created_at_ms: created,
        expires_at_ms: Some(expires),
        retired_at_ms: None,
        revoked_at_ms: None,
        revocation_reason: None,
        public_key_b64: pk_b64,
        sha256_fingerprint: fingerprint,
        secret_key_file: Some(sec_filename),
        encrypted,
    };

    Ok((record, pk, sk))
}

fn load_mldsa65_keypair(
    key_dir: &Path,
    record: &KeyRecord,
) -> Result<(ml_dsa_65::PublicKey, ml_dsa_65::PrivateKey), String> {
    if record.algorithm != SignatureAlgorithm::MlDsa65 {
        return Err(format!(
            "Active key {} has unsupported signing algorithm {:?}",
            record.kid, record.algorithm
        ));
    }

    let b64 = base64::engine::general_purpose::STANDARD;
    let pk_vec = b64
        .decode(record.public_key_b64.trim())
        .map_err(|_| format!("Invalid base64 public key for {}", record.kid))?;
    if sha256_hex(&pk_vec) != record.sha256_fingerprint {
        return Err(format!(
            "Public key fingerprint mismatch for {}",
            record.kid
        ));
    }
    let pk_arr: [u8; ml_dsa_65::PK_LEN] = pk_vec
        .try_into()
        .map_err(|_| format!("Invalid ML-DSA-65 public key length for {}", record.kid))?;
    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
        .map_err(|e| format!("Failed to parse ML-DSA-65 public key {}: {}", record.kid, e))?;

    let sec_rel = record
        .secret_key_file
        .as_deref()
        .ok_or_else(|| format!("Key {} has no private key file on disk", record.kid))?;
    let sec_path = key_dir.join(KEYS_SUBDIR).join(sec_rel);
    if !sec_path.exists() {
        return Err(format!("Missing private key file: {}", sec_path.display()));
    }
    check_secret_file_permissions(&sec_path)?;

    let raw_bytes = Zeroizing::new(
        fs::read(&sec_path)
            .map_err(|e| format!("Failed to read private key {}: {}", sec_path.display(), e))?,
    );

    let sk_vec = if record.encrypted {
        let pass = std::env::var("N3XA_KEY_PASSPHRASE")
            .ok()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| {
                format!(
                    "Key {} is encrypted; set N3XA_KEY_PASSPHRASE to unlock private key.",
                    record.kid
                )
            })?;
        decrypt_secret_key(raw_bytes.as_slice(), &record.kid, &pass)?
    } else {
        raw_bytes
    };

    let sk_arr: [u8; ml_dsa_65::SK_LEN] = sk_vec
        .as_slice()
        .try_into()
        .map_err(|_| format!("Invalid ML-DSA-65 secret key length for {}", record.kid))?;
    let mut sk_arr_zero = Zeroizing::new(sk_arr);
    let sk = ml_dsa_65::PrivateKey::try_from_bytes(*sk_arr_zero)
        .map_err(|e| format!("Failed to parse ML-DSA-65 secret key {}: {}", record.kid, e))?;
    sk_arr_zero.zeroize();

    validate_mldsa65_keypair(&pk, &sk)?;
    Ok((pk, sk))
}

fn save_manifest(key_dir: &Path, manifest: &KeystoreManifest) -> Result<(), String> {
    let manifest_path = key_dir.join(KEYSTORE_FILENAME);
    let json = serde_json::to_vec_pretty(manifest)
        .map_err(|e| format!("Failed to serialize keystore manifest: {}", e))?;
    write_atomic_file(&manifest_path, &json, true, false)
}

// ---------------------------------------------------------------------------
// Core Rust methods
// ---------------------------------------------------------------------------
impl MerkleTreeLedger {
    /// Resolve keystore directory from `N3XA_KEY_DIR` or ledger path parent.
    fn resolve_key_dir(ledger_path: &str) -> PathBuf {
        if let Ok(env_dir) = std::env::var("N3XA_KEY_DIR") {
            if !env_dir.trim().is_empty() {
                return PathBuf::from(env_dir);
            }
        }
        Path::new(ledger_path)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    }

    /// Initialize or load the keystore with fail-closed validation.
    /// Automatically registers legacy v1.0.0 `n3xa_ledger_key.pub` (if present)
    /// as a `Retired` historical verification key and provisions an active FIPS 204
    /// ML-DSA-65 keypair when initializing for the first time.
    fn init_or_load_keystore(
        key_dir: &Path,
    ) -> Result<
        (
            KeystoreManifest,
            String,
            ml_dsa_65::PublicKey,
            ml_dsa_65::PrivateKey,
            bool,
        ),
        String,
    > {
        if !key_dir.exists() {
            ensure_secure_dir(key_dir)?;
        } else {
            validate_parent_dir_safe(key_dir, false)?;
        }
        let keys_subdir = key_dir.join(KEYS_SUBDIR);
        ensure_secure_dir(&keys_subdir)?;
        let manifest_path = key_dir.join(KEYSTORE_FILENAME);

        if manifest_path.exists() {
            verify_secret_file_permissions(&manifest_path)?;
            let bytes = fs::read(&manifest_path).map_err(|e| {
                format!("Failed to read keystore {}: {}", manifest_path.display(), e)
            })?;
            let mut manifest: KeystoreManifest = serde_json::from_slice(&bytes).map_err(|e| {
                format!(
                    "CRITICAL: Corrupted keystore manifest {} ({}). Refusing to overwrite existing keys.",
                    manifest_path.display(),
                    e
                )
            })?;

            let active_kid = manifest.active_kid.clone().ok_or_else(|| {
                "Keystore has no active signing key; run key recovery or rotation.".to_string()
            })?;

            // Refresh status if active key has expired
            let now = now_millis();
            let active_idx = manifest
                .keys
                .iter()
                .position(|k| k.kid == active_kid)
                .ok_or_else(|| {
                    format!("Active KID '{}' missing from keystore records", active_kid)
                })?;

            if manifest.keys[active_idx].status == KeyStatus::Revoked {
                return Err(format!(
                    "Active KID '{}' is revoked; refuse to sign.",
                    active_kid
                ));
            }
            if let Some(exp) = manifest.keys[active_idx].expires_at_ms {
                if now > exp {
                    manifest.keys[active_idx].status = KeyStatus::Expired;
                    let _ = save_manifest(key_dir, &manifest);
                    return Err(format!(
                        "Active signing key '{}' expired at {} ms. Rotate key before resuming signing.",
                        active_kid, exp
                    ));
                }
            }
            if manifest.keys[active_idx].status != KeyStatus::Active {
                return Err(format!(
                    "Active KID '{}' has non-active status {:?}",
                    active_kid, manifest.keys[active_idx].status
                ));
            }

            let (pk, sk) = load_mldsa65_keypair(key_dir, &manifest.keys[active_idx])?;
            return Ok((manifest, active_kid, pk, sk, false));
        }

        // No v1.0.1 keystore yet — check if legacy v1.0.0 keys exist on disk for migration
        let mut keys = Vec::new();
        let mut migrated_legacy = false;
        let legacy_pub_path = key_dir.join("n3xa_ledger_key.pub");
        if legacy_pub_path.exists() {
            let legacy_pk = fs::read(&legacy_pub_path).map_err(|e| {
                format!(
                    "Found legacy key {} but failed to read it: {}",
                    legacy_pub_path.display(),
                    e
                )
            })?;
            #[cfg(feature = "legacy-dilithium3")]
            {
                <dilithium3::PublicKey as PqPublicKeyTrait>::from_bytes(&legacy_pk).map_err(
                    |_| {
                        format!(
                            "Legacy key {} is corrupted; refusing silent overwrite.",
                            legacy_pub_path.display()
                        )
                    },
                )?;
            }
            let b64 = base64::engine::general_purpose::STANDARD;
            let legacy_kid = compute_kid(&SignatureAlgorithm::LegacyDilithium3, &legacy_pk);
            keys.push(KeyRecord {
                kid: legacy_kid,
                algorithm: SignatureAlgorithm::LegacyDilithium3,
                status: KeyStatus::Retired,
                created_at_ms: now_millis(),
                expires_at_ms: None,
                retired_at_ms: Some(now_millis()),
                revoked_at_ms: None,
                revocation_reason: Some(
                    "Migrated from v1.0.0 Dilithium3 to FIPS 204 ML-DSA-65".to_string(),
                ),
                public_key_b64: b64.encode(&legacy_pk),
                sha256_fingerprint: sha256_hex(&legacy_pk),
                secret_key_file: None,
                encrypted: false,
            });
            migrated_legacy = true;
        }

        let (active_record, pk, sk) = generate_mldsa65_record_and_persist(key_dir)?;
        let active_kid = active_record.kid.clone();
        keys.push(active_record);

        let manifest = KeystoreManifest {
            version: String::from("1.0.1"),
            active_kid: Some(active_kid.clone()),
            keys,
        };
        save_manifest(key_dir, &manifest)?;

        eprintln!(
            "[🔑] FIPS 204 ML-DSA-65 keystore initialized in {} (Active KID: {})",
            key_dir.display(),
            active_kid
        );
        Ok((manifest, active_kid, pk, sk, migrated_legacy))
    }

    /// Fail-closed constructor returning `Result<Self, String>`.
    pub fn try_new(path: String) -> Result<Self, String> {
        let key_dir = Self::resolve_key_dir(&path);
        let (manifest, active_kid, pk, sk, migrated_legacy) =
            Self::init_or_load_keystore(&key_dir)?;
        let current_root_hash = Self::reconstruct_chain_head(&path);

        let mut ledger = MerkleTreeLedger {
            file_path: path,
            key_dir,
            current_root_hash,
            manifest,
            active_kid,
            signing_pk: pk,
            signing_sk: sk,
        };

        if migrated_legacy {
            ledger
                .append_key_event(
                    "KEY_MIGRATION",
                    &ledger.active_kid.clone(),
                    "Migrated v1.0.0 LegacyDilithium3 (retired) to FIPS 204 ML-DSA-65",
                )
                .map_err(|e| format!("Failed to record migration event: {}", e))?;
        }

        Ok(ledger)
    }

    /// Reconstruct the head of the hash chain from an existing ledger file.
    /// Expands tail seek progressively so large ML-DSA-65 lines never silently reset to GENESIS.
    pub fn reconstruct_chain_head(file_path: &str) -> String {
        let file = match File::open(file_path) {
            Ok(f) => f,
            Err(_) => return String::from("GENESIS"),
        };
        let file_len = match file.metadata() {
            Ok(m) => m.len(),
            Err(_) => return String::from("GENESIS"),
        };
        if file_len == 0 {
            return String::from("GENESIS");
        }

        use std::io::{Seek, SeekFrom};
        let mut reader = BufReader::new(file);
        for window in [16_384u64, 65_536u64, 262_144u64, file_len] {
            let seek_bytes = std::cmp::min(file_len, window);
            let start_pos = file_len - seek_bytes;
            let _ = reader.seek(SeekFrom::Start(start_pos));
            if start_pos > 0 {
                let mut discard = String::new();
                let _ = reader.read_line(&mut discard);
            }

            let mut last_hash = None;
            for line in (&mut reader).lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    let content = if let Some(idx) = trimmed.find(" | SIG:") {
                        &trimmed[..idx]
                    } else {
                        trimmed
                    };
                    let parts: Vec<&str> = content.split(" | ").collect();
                    if parts.len() >= 2 {
                        let h = parts[1].trim();
                        if h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()) {
                            last_hash = Some(h.to_string());
                        }
                    }
                }
            }
            if let Some(h) = last_hash {
                return h;
            }
            if seek_bytes == file_len {
                break;
            }
        }
        String::from("GENESIS")
    }

    /// Sign an entry payload (including `| ALG:ML-DSA-65 | KID:<kid>`) using FIPS 204 ML-DSA-65.
    fn sign_entry_text(&self, body_without_sig: &str) -> Result<(String, String), String> {
        let signed_payload = format!(
            "{} | ALG:{} | KID:{}",
            body_without_sig,
            SignatureAlgorithm::MlDsa65.as_str(),
            self.active_kid
        );
        let sig = self
            .signing_sk
            .try_sign(signed_payload.as_bytes(), LEDGER_SIG_CONTEXT)
            .map_err(|e| format!("ML-DSA-65 signing failed: {}", e))?;
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig);
        Ok((signed_payload, sig_b64))
    }

    /// Verify an ML-DSA-65 base64 signature against a specific public key.
    fn verify_mldsa65_b64(pk_b64: &str, payload: &str, sig_b64: &str) -> bool {
        let b64 = base64::engine::general_purpose::STANDARD;
        let pk_vec = match b64.decode(pk_b64.trim()) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let pk_arr: [u8; ml_dsa_65::PK_LEN] = match pk_vec.try_into() {
            Ok(a) => a,
            Err(_) => return false,
        };
        let pk = match ml_dsa_65::PublicKey::try_from_bytes(pk_arr) {
            Ok(p) => p,
            Err(_) => return false,
        };
        let sig_vec = match b64.decode(sig_b64.trim()) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let sig_arr: [u8; ml_dsa_65::SIG_LEN] = match sig_vec.try_into() {
            Ok(a) => a,
            Err(_) => return false,
        };
        pk.verify(payload.as_bytes(), &sig_arr, LEDGER_SIG_CONTEXT)
    }

    /// Sign arbitrary detached payload bytes with an explicit domain-separation context.
    pub fn sign_bytes_detached_ctx(
        &self,
        context: &[u8],
        msg: &[u8],
    ) -> Result<(String, String, String), String> {
        let sig = self
            .signing_sk
            .try_sign(msg, context)
            .map_err(|e| format!("ML-DSA-65 detached signing failed: {}", e))?;
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig);
        Ok((
            self.active_kid.clone(),
            SignatureAlgorithm::MlDsa65.as_str().to_string(),
            sig_b64,
        ))
    }

    /// Sign arbitrary detached payload bytes (used for signed rule updates).
    pub fn sign_bytes_detached(&self, msg: &[u8]) -> Result<(String, String, String), String> {
        self.sign_bytes_detached_ctx(RULE_SIG_CONTEXT, msg)
    }

    /// Verify an arbitrary payload + detached base64 signature against an already-loaded
    /// `KeystoreManifest`, validating algorithm (`ML-DSA-65`), key status, and `.pub` SHA-256 fingerprint.
    pub fn verify_bytes_against_manifest_ctx(
        manifest: &KeystoreManifest,
        kid: &str,
        alg: &str,
        context: &[u8],
        msg: &[u8],
        sig_b64: &str,
    ) -> Result<(), String> {
        if alg != SignatureAlgorithm::MlDsa65.as_str() {
            return Err(format!(
                "Unsupported signature algorithm '{}'; expected ML-DSA-65.",
                alg
            ));
        }
        let rec = manifest
            .keys
            .iter()
            .find(|k| k.kid == kid)
            .ok_or_else(|| format!("Key ID '{}' not found in keystore.", kid))?;
        if rec.algorithm != SignatureAlgorithm::MlDsa65 {
            return Err(format!(
                "Key ID '{}' uses algorithm {:?}, expected ML-DSA-65.",
                kid, rec.algorithm
            ));
        }
        if !matches!(rec.status, KeyStatus::Active | KeyStatus::Retired) {
            return Err(format!(
                "Key ID '{}' is not trusted for verification (status={:?}).",
                kid, rec.status
            ));
        }
        let b64 = base64::engine::general_purpose::STANDARD;
        let pk_vec = b64
            .decode(rec.public_key_b64.trim())
            .map_err(|_| format!("Invalid base64 public key for KID '{}'.", kid))?;
        let computed_fp = sha256_hex(&pk_vec);
        if computed_fp != rec.sha256_fingerprint {
            return Err(format!(
                "Public key fingerprint mismatch for KID '{}' (keystore corrupted or tampered).",
                kid
            ));
        }
        let pk_arr = <[u8; ml_dsa_65::PK_LEN]>::try_from(pk_vec)
            .map_err(|_| format!("Invalid ML-DSA-65 public key length for KID '{}'.", kid))?;
        let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
            .map_err(|_| format!("Malformed ML-DSA-65 public key bytes for KID '{}'.", kid))?;
        let sig_vec = b64
            .decode(sig_b64.trim())
            .map_err(|_| "Malformed base64 signature payload.".to_string())?;
        let sig_arr = <[u8; ml_dsa_65::SIG_LEN]>::try_from(sig_vec)
            .map_err(|_| "Invalid ML-DSA-65 signature length.".to_string())?;
        if pk.verify(msg, &sig_arr, context) {
            Ok(())
        } else {
            Err(format!(
                "ML-DSA-65 signature verification failed for KID '{}'.",
                kid
            ))
        }
    }

    /// Verify detached payload bytes against a keystore directory (`n3xa_keystore.json` public keys)
    /// without requiring private-key decryption passphrases.
    pub fn verify_detached_with_key_dir_ctx(
        key_dir: &Path,
        kid: &str,
        alg: &str,
        context: &[u8],
        msg: &[u8],
        sig_b64: &str,
    ) -> Result<(), String> {
        let manifest_path = key_dir.join(KEYSTORE_FILENAME);
        if !manifest_path.exists() {
            return Err(format!(
                "Keystore manifest '{}' not found for signature verification.",
                manifest_path.display()
            ));
        }
        verify_secret_file_permissions(&manifest_path)?;
        let bytes = fs::read(&manifest_path).map_err(|e| {
            format!(
                "Failed reading keystore '{}': {}",
                manifest_path.display(),
                e
            )
        })?;
        let manifest: KeystoreManifest = serde_json::from_slice(&bytes)
            .map_err(|e| format!("Corrupted keystore '{}': {}", manifest_path.display(), e))?;
        Self::verify_bytes_against_manifest_ctx(&manifest, kid, alg, context, msg, sig_b64)
    }

    /// Verify arbitrary detached payload bytes against any trusted active/retired key in keystore
    /// using an explicit domain-separation context.
    pub fn verify_bytes_with_keystore_ctx(
        &self,
        kid: &str,
        alg: &str,
        context: &[u8],
        msg: &[u8],
        sig_b64: &str,
    ) -> bool {
        Self::verify_bytes_against_manifest_ctx(&self.manifest, kid, alg, context, msg, sig_b64)
            .is_ok()
    }

    /// Verify arbitrary detached payload bytes (rulesets) against trusted keystore.
    pub fn verify_bytes_with_keystore(
        &self,
        kid: &str,
        alg: &str,
        msg: &[u8],
        sig_b64: &str,
    ) -> bool {
        self.verify_bytes_with_keystore_ctx(kid, alg, RULE_SIG_CONTEXT, msg, sig_b64)
    }

    /// Verify a v1.0.0 legacy Dilithium3 base64 signature against a legacy public key.
    fn verify_legacy_dilithium3_b64(pk_b64: &str, payload: &str, sig_b64: &str) -> Option<bool> {
        #[cfg(feature = "legacy-dilithium3")]
        {
            let b64 = base64::engine::general_purpose::STANDARD;
            let pk_bytes = b64.decode(pk_b64.trim()).ok()?;
            let sig_bytes = b64.decode(sig_b64.trim()).ok()?;
            let pk = <dilithium3::PublicKey as PqPublicKeyTrait>::from_bytes(&pk_bytes).ok()?;
            let sig = <dilithium3::DetachedSignature as PqDetachedSigTrait>::from_bytes(&sig_bytes)
                .ok()?;
            Some(dilithium3::verify_detached_signature(&sig, payload.as_bytes(), &pk).is_ok())
        }
        #[cfg(not(feature = "legacy-dilithium3"))]
        {
            let _ = (pk_b64, payload, sig_b64);
            None
        }
    }

    /// Verify an entry payload against the active key (convenience wrapper).
    pub fn verify_payload(&self, payload: &str, sig_b64: &str) -> bool {
        let sig_vec = match base64::engine::general_purpose::STANDARD.decode(sig_b64.trim()) {
            Ok(b) => b,
            Err(_) => return false,
        };
        let sig_arr: [u8; ml_dsa_65::SIG_LEN] = match sig_vec.try_into() {
            Ok(a) => a,
            Err(_) => return false,
        };
        self.signing_pk
            .verify(payload.as_bytes(), &sig_arr, LEDGER_SIG_CONTEXT)
    }

    /// Compute the next hash in the chain: SHA-256(prev_root || payload).
    fn chain_hash(&mut self, payload: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.current_root_hash.as_bytes());
        hasher.update(payload.as_bytes());
        let new_hash = format!("{:x}", hasher.finalize());
        self.current_root_hash = new_hash.clone();
        new_hash
    }

    /// Extract timestamp prefix (milliseconds) from a ledger line.
    fn extract_timestamp_ms(line: &str) -> Option<u64> {
        line.split(" | ").next()?.trim().parse::<u64>().ok()
    }

    /// Verify a single ledger line's signature across active, retired, revoked, and legacy keys.
    pub fn verify_entry(&self, line: &str) -> VerifyResult {
        let Some(sig_idx) = line.find(" | SIG:") else {
            return VerifyResult::LegacyUnsigned;
        };

        let signed_payload = &line[..sig_idx];
        let sig_b64 = &line[sig_idx + 7..];
        let entry_ts = Self::extract_timestamp_ms(line);

        // Check for v1.0.1 explicit algorithm + KID metadata bound inside signed_payload
        if let Some(alg_idx) = signed_payload.rfind(" | ALG:") {
            let meta = &signed_payload[alg_idx + 7..];
            let mut parts = meta.split(" | KID:");
            let alg_str = parts.next().unwrap_or("").trim();
            let kid_str = parts.next().unwrap_or("").trim();

            if alg_str != SignatureAlgorithm::MlDsa65.as_str() || kid_str.is_empty() {
                return VerifyResult::TamperedSignature;
            }

            let Some(key_rec) = self.manifest.keys.iter().find(|k| k.kid == kid_str) else {
                return VerifyResult::UnknownKey(kid_str.to_string());
            };
            if key_rec.algorithm != SignatureAlgorithm::MlDsa65 {
                return VerifyResult::TamperedSignature;
            }

            if !Self::verify_mldsa65_b64(&key_rec.public_key_b64, signed_payload, sig_b64) {
                return VerifyResult::TamperedSignature;
            }

            return match key_rec.status {
                KeyStatus::Active => VerifyResult::Valid,
                KeyStatus::Retired => VerifyResult::ValidRetiredKey,
                KeyStatus::Expired => {
                    if let (Some(ts), Some(exp)) = (entry_ts, key_rec.expires_at_ms) {
                        if ts <= exp {
                            VerifyResult::ValidRetiredKey
                        } else {
                            VerifyResult::ExpiredKeyAtSigning
                        }
                    } else {
                        VerifyResult::ExpiredKeyAtSigning
                    }
                }
                KeyStatus::Revoked => {
                    let signed_after_revocation = match (entry_ts, key_rec.revoked_at_ms) {
                        (Some(ts), Some(rev)) => ts > rev,
                        _ => true,
                    };
                    VerifyResult::RevokedKey {
                        signed_after_revocation,
                    }
                }
            };
        }

        // Otherwise check legacy v1.0.0 Dilithium3 entries (registered as LegacyDilithium3)
        let legacy_keys: Vec<&KeyRecord> = self
            .manifest
            .keys
            .iter()
            .filter(|k| k.algorithm == SignatureAlgorithm::LegacyDilithium3)
            .collect();

        if legacy_keys.is_empty() {
            return VerifyResult::TamperedSignature;
        }

        let mut saw_unsupported = false;
        for rec in legacy_keys {
            match Self::verify_legacy_dilithium3_b64(&rec.public_key_b64, signed_payload, sig_b64) {
                Some(true) => {
                    return match rec.status {
                        KeyStatus::Revoked => VerifyResult::RevokedKey {
                            signed_after_revocation: true,
                        },
                        _ => VerifyResult::ValidLegacyDilithium3,
                    };
                }
                Some(false) => {}
                None => saw_unsupported = true,
            }
        }

        if saw_unsupported {
            VerifyResult::UnsupportedLegacyAlgorithm
        } else {
            VerifyResult::TamperedSignature
        }
    }

    /// Extract `(recorded_hash, payload)` from an entry line for SHA-256 hash-chain verification.
    fn parse_entry_payload(line: &str) -> Option<(String, String)> {
        let mut content = if let Some(sig_idx) = line.find(" | SIG:") {
            &line[..sig_idx]
        } else {
            line
        };
        if let Some(alg_idx) = content.rfind(" | ALG:") {
            content = &content[..alg_idx];
        }

        let parts: Vec<&str> = content.split(" | ").collect();
        if parts.len() < 3 {
            return None;
        }
        let timestamp = parts[0].trim();
        let recorded_hash = parts[1].trim().to_string();
        if recorded_hash.len() != 64 || !recorded_hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }

        if parts[2].starts_with("BREAK-GLASS") && parts.len() >= 6 {
            let op = parts[3].trim().strip_prefix("Operator: ")?;
            let reason = parts[4].trim().strip_prefix("Reason: ")?;
            let target = parts[5].trim().strip_prefix("Target: ")?;
            let payload = format!("{}_BREAK-GLASS_{}_{}_{}", timestamp, op, reason, target);
            Some((recorded_hash, payload))
        } else if parts[2].starts_with("KEY-EVENT") && parts.len() >= 6 {
            let action = parts[3].trim().strip_prefix("Action: ")?;
            let kid = parts[4].trim().strip_prefix("SubjectKID: ")?;
            let detail = parts[5].trim().strip_prefix("Detail: ")?;
            let payload = format!("{}_KEY-EVENT_{}_{}_{}", timestamp, action, kid, detail);
            Some((recorded_hash, payload))
        } else if parts.len() >= 5 {
            let ip = parts[2].trim().strip_prefix("IP: ")?;
            let zta_str = parts[3].trim().strip_prefix("ZTA: ")?;
            let conf_str = parts[4].trim().strip_prefix("Conf: ")?;
            // Validate numeric fields parse cleanly and use exact formatted strings for hash verification
            let _: f64 = zta_str.parse().ok()?;
            let _: f64 = conf_str.parse().ok()?;
            let payload = format!("{}_{}_{}_{}", timestamp, ip, zta_str, conf_str);
            Some((recorded_hash, payload))
        } else {
            None
        }
    }

    /// Verify every entry in the ledger file (signatures only).
    pub fn verify_all(&self) -> Vec<(usize, VerifyResult)> {
        let mut results = Vec::new();
        if let Ok(file) = File::open(&self.file_path) {
            let reader = BufReader::new(file);
            for (idx, line) in reader.lines().enumerate() {
                if let Ok(line) = line {
                    if line.trim().is_empty() {
                        continue;
                    }
                    results.push((idx + 1, self.verify_entry(&line)));
                }
            }
        }
        results
    }

    /// Full forensic audit: verifies post-quantum signatures AND SHA-256 hash-chain continuity.
    /// Never silently skips unparseable/corrupted lines.
    pub fn audit_full_chain(&self) -> LedgerAuditReport {
        self.audit_full_chain_at(Path::new(&self.file_path))
    }

    fn audit_full_chain_at(&self, target_path: &Path) -> LedgerAuditReport {
        if let Ok(meta) = fs::symlink_metadata(target_path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return LedgerAuditReport {
                    total_entries: 0,
                    valid_entries: 0,
                    tampered_entries: 1,
                    unsigned_entries: 0,
                    chain_intact: false,
                    failure_line: None,
                    failure_reason: Some(format!(
                        "Refusing symlink or non-regular ledger file {}",
                        target_path.display()
                    )),
                };
            }
        }

        let file = match File::open(target_path) {
            Ok(f) => f,
            Err(e) => {
                return LedgerAuditReport {
                    total_entries: 0,
                    valid_entries: 0,
                    tampered_entries: 0,
                    unsigned_entries: 0,
                    chain_intact: false,
                    failure_line: None,
                    failure_reason: Some(format!("Cannot open ledger: {}", e)),
                };
            }
        };

        let reader = BufReader::new(file);
        let mut prev_hash = String::from("GENESIS");
        let mut total: usize = 0;
        let mut valid: usize = 0;
        let mut tampered: usize = 0;
        let mut unsigned: usize = 0;
        let mut failure_line = None;
        let mut failure_reason = None;

        for (idx, line_res) in reader.lines().enumerate() {
            let line_num = idx + 1;
            let line = match line_res {
                Ok(l) => l,
                Err(e) => {
                    tampered += 1;
                    if failure_line.is_none() {
                        failure_line = Some(line_num);
                        failure_reason = Some(format!("Line {} I/O read error: {}", line_num, e));
                    }
                    continue;
                }
            };
            if line.trim().is_empty() {
                continue;
            }
            total += 1;

            let sig_res = self.verify_entry(&line);
            match &sig_res {
                VerifyResult::Valid
                | VerifyResult::ValidRetiredKey
                | VerifyResult::ValidLegacyDilithium3 => {
                    valid += 1;
                }
                VerifyResult::RevokedKey {
                    signed_after_revocation: false,
                } => {
                    // Historical entry validly signed prior to later revocation
                    valid += 1;
                }
                VerifyResult::RevokedKey {
                    signed_after_revocation: true,
                } => {
                    tampered += 1;
                    if failure_line.is_none() {
                        failure_line = Some(line_num);
                        failure_reason = Some(format!(
                            "Line {} signed with a key after its revocation timestamp",
                            line_num
                        ));
                    }
                    continue;
                }
                VerifyResult::ExpiredKeyAtSigning => {
                    tampered += 1;
                    if failure_line.is_none() {
                        failure_line = Some(line_num);
                        failure_reason =
                            Some(format!("Line {} signed with an expired key", line_num));
                    }
                    continue;
                }
                VerifyResult::LegacyUnsigned => {
                    unsigned += 1;
                    if failure_line.is_none() {
                        failure_line = Some(line_num);
                        failure_reason = Some(format!(
                            "Line {} is unsigned (missing detached PQC signature)",
                            line_num
                        ));
                    }
                    continue;
                }
                VerifyResult::UnsupportedLegacyAlgorithm => {
                    tampered += 1;
                    if failure_line.is_none() {
                        failure_line = Some(line_num);
                        failure_reason = Some(format!(
                            "Line {} uses legacy Dilithium3 signature but binary lacks legacy-dilithium3 feature",
                            line_num
                        ));
                    }
                    continue;
                }
                VerifyResult::UnknownKey(kid) => {
                    tampered += 1;
                    if failure_line.is_none() {
                        failure_line = Some(line_num);
                        failure_reason = Some(format!(
                            "Line {} signed by unknown key ID '{}'",
                            line_num, kid
                        ));
                    }
                    continue;
                }
                VerifyResult::TamperedSignature => {
                    tampered += 1;
                    if failure_line.is_none() {
                        failure_line = Some(line_num);
                        failure_reason = Some(format!(
                            "Line {} failed post-quantum signature verification",
                            line_num
                        ));
                    }
                    continue;
                }
            }

            if let Some((recorded_hash, payload)) = Self::parse_entry_payload(&line) {
                let mut hasher = Sha256::new();
                hasher.update(prev_hash.as_bytes());
                hasher.update(payload.as_bytes());
                let expected_hash = format!("{:x}", hasher.finalize());

                if recorded_hash != expected_hash {
                    valid = valid.saturating_sub(1);
                    tampered += 1;
                    if failure_line.is_none() {
                        failure_line = Some(line_num);
                        failure_reason = Some(format!(
                            "Line {} hash chain mismatch (expected {}, recorded {})",
                            line_num, expected_hash, recorded_hash
                        ));
                    }
                }
                prev_hash = recorded_hash;
            } else {
                tampered += 1;
                if failure_line.is_none() {
                    failure_line = Some(line_num);
                    failure_reason = Some(format!(
                        "Line {} has unparseable or corrupted ledger payload structure",
                        line_num
                    ));
                }
            }
        }

        let chain_intact = failure_line.is_none() && tampered == 0 && unsigned == 0;
        LedgerAuditReport {
            total_entries: total,
            valid_entries: valid,
            tampered_entries: tampered,
            unsigned_entries: unsigned,
            chain_intact,
            failure_line,
            failure_reason,
        }
    }

    fn resolve_ledger_max_bytes() -> u64 {
        std::env::var("N3XA_LEDGER_MAX_BYTES")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_LEDGER_MAX_BYTES)
    }

    fn archives_dir(&self) -> PathBuf {
        self.key_dir.join(LEDGER_ARCHIVES_SUBDIR)
    }

    fn canonical_archive_manifest_bytes(
        archive_filename: &str,
        segment_sha256: &str,
        closing_root_hash: &str,
        prev_archive_sha256: Option<&str>,
        entry_count: usize,
        created_at_ms: u64,
    ) -> Vec<u8> {
        format!(
            "N3XA-ARCHIVE-v1|{}|{}|{}|{}|{}|{}",
            archive_filename,
            segment_sha256,
            closing_root_hash,
            prev_archive_sha256.unwrap_or("GENESIS"),
            entry_count,
            created_at_ms
        )
        .into_bytes()
    }

    fn archive_segment_if_needed(
        &mut self,
        force: bool,
        reason: &str,
    ) -> Result<Option<LedgerArchiveManifest>, String> {
        let max_bytes = Self::resolve_ledger_max_bytes();
        if !force && max_bytes == 0 {
            return Ok(None);
        }

        let active_path = PathBuf::from(&self.file_path);
        let meta = match fs::symlink_metadata(&active_path) {
            Ok(m) => {
                if m.file_type().is_symlink() || !m.is_file() {
                    return Err(format!(
                        "CRITICAL: Ledger path '{}' is a symlink or non-regular file.",
                        active_path.display()
                    ));
                }
                m
            }
            Err(_) => return Ok(None),
        };

        if meta.len() == 0 || (!force && meta.len() < max_bytes) {
            return Ok(None);
        }

        // Refuse to archive or launder a corrupted active ledger
        let pre_audit = self.audit_full_chain_at(&active_path);
        if !pre_audit.chain_intact {
            return Err(format!(
                "CRITICAL: Refusing to archive tampered ledger segment ({}).",
                pre_audit
                    .failure_reason
                    .unwrap_or_else(|| "integrity failure".to_string())
            ));
        }

        // Find prior archive digest to link manifest continuity
        let archives_dir = self.archives_dir();
        ensure_secure_dir(&archives_dir)?;
        let prev_archive_sha = self
            .list_archive_files_sorted(&archives_dir)
            .into_iter()
            .last()
            .and_then(|p| fs::read(&p).ok().map(|b| sha256_hex(&b)));

        // 1. Append closing seal entry directly into current ledger
        let pre_seal_root = self.current_root_hash.clone();
        let seal_ts = now_millis();
        let seal_detail = sanitize_ledger_field(&format!(
            "entries={} pre_seal_root={} reason={}",
            pre_audit.total_entries, pre_seal_root, reason
        ));
        let seal_payload = format!(
            "{}_KEY-EVENT_LEDGER_ARCHIVE_SEAL_{}_{}",
            seal_ts, self.active_kid, seal_detail
        );
        let seal_hash = self.chain_hash(&seal_payload);
        let seal_body = format!(
            "{} | {} | KEY-EVENT | Action: LEDGER_ARCHIVE_SEAL | SubjectKID: {} | Detail: {}",
            seal_ts, seal_hash, self.active_kid, seal_detail
        );
        let (signed_seal, sig_seal) = self.sign_entry_text(&seal_body)?;
        {
            let mut f = open_no_follow_append(&active_path, 0o600, false)?;
            writeln!(f, "{} | SIG:{}", signed_seal, sig_seal)
                .and_then(|_| f.sync_all())
                .map_err(|e| format!("Failed writing ledger archive seal: {}", e))?;
        }

        // 2. Hash exact sealed archive bytes & select unique archive filename
        let archive_bytes = fs::read(&active_path)
            .map_err(|e| format!("Failed reading sealed ledger for archive: {}", e))?;
        let segment_sha256 = sha256_hex(&archive_bytes);
        let closing_root_hash = seal_hash;
        let entry_count = pre_audit.total_entries + 1;

        let mut seq = 0u32;
        let archive_filename = loop {
            let cand = if seq == 0 {
                format!("ledger-{}.log", seal_ts)
            } else {
                format!("ledger-{}-{}.log", seal_ts, seq)
            };
            if !archives_dir.join(&cand).exists() {
                break cand;
            }
            seq += 1;
        };
        let archive_path = archives_dir.join(&archive_filename);

        // 3. Move active sealed ledger into archives/ and sign detached ML-DSA-65 archive manifest
        fs::rename(&active_path, &archive_path).map_err(|e| {
            format!(
                "Failed archiving {} to {}: {}",
                active_path.display(),
                archive_path.display(),
                e
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&archive_path, fs::Permissions::from_mode(0o600));
        }

        let canonical_msg = Self::canonical_archive_manifest_bytes(
            &archive_filename,
            &segment_sha256,
            &closing_root_hash,
            prev_archive_sha.as_deref(),
            entry_count,
            seal_ts,
        );
        let (kid, alg, sig_b64) =
            self.sign_bytes_detached_ctx(LEDGER_ARCHIVE_CONTEXT, &canonical_msg)?;
        let manifest = LedgerArchiveManifest {
            format: "N3XA-ARCHIVE-v1".to_string(),
            archive_filename: archive_filename.clone(),
            segment_sha256: segment_sha256.clone(),
            closing_root_hash: closing_root_hash.clone(),
            prev_archive_sha256: prev_archive_sha,
            entry_count,
            created_at_ms: seal_ts,
            kid,
            algorithm: alg,
            context: String::from_utf8_lossy(LEDGER_ARCHIVE_CONTEXT).to_string(),
            signature_b64: sig_b64,
        };
        let manifest_path = archives_dir.join(format!("{}.manifest.json", archive_filename));
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| format!("Failed serializing archive manifest: {}", e))?;
        write_atomic_file(&manifest_path, &manifest_bytes, true, true)?;

        // 4. Start new active ledger anchored via cryptographically chained checkpoint entry
        self.current_root_hash = String::from("GENESIS");
        let ck_ts = now_millis();
        let ck_detail = sanitize_ledger_field(&format!(
            "prev_archive={} prev_sha256={} prev_closing_root={}",
            archive_filename, segment_sha256, closing_root_hash
        ));
        let ck_payload = format!(
            "{}_KEY-EVENT_LEDGER_ARCHIVE_CHECKPOINT_{}_{}",
            ck_ts, self.active_kid, ck_detail
        );
        let ck_hash = self.chain_hash(&ck_payload);
        let ck_body = format!(
            "{} | {} | KEY-EVENT | Action: LEDGER_ARCHIVE_CHECKPOINT | SubjectKID: {} | Detail: {}",
            ck_ts, ck_hash, self.active_kid, ck_detail
        );
        let (signed_ck, sig_ck) = self.sign_entry_text(&ck_body)?;
        {
            let mut f = open_no_follow_append(&active_path, 0o600, false)?;
            writeln!(f, "{} | SIG:{}", signed_ck, sig_ck)
                .and_then(|_| f.sync_all())
                .map_err(|e| format!("Failed writing new ledger segment checkpoint: {}", e))?;
        }

        Ok(Some(manifest))
    }

    fn list_archive_files_sorted(&self, archives_dir: &Path) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = fs::read_dir(archives_dir)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.starts_with("ledger-") && s.ends_with(".log"))
                    .unwrap_or(false)
            })
            .collect();
        files.sort();
        files
    }

    /// Explicitly seal and archive the active ledger segment.
    pub fn archive_active_ledger(
        &mut self,
        reason: &str,
    ) -> Result<Option<LedgerArchiveManifest>, String> {
        let lock = LEDGER_DISK_LOCK.get_or_init(|| StdMutex::new(()));
        let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        self.archive_segment_if_needed(true, reason)
    }

    /// Verify active ledger plus every cryptographically sealed archive in `ledger_archives/`
    /// and check cross-segment hash/checkpoint continuity.
    pub fn audit_chain_with_archives(&self) -> ArchiveChainAuditReport {
        let active_report = self.audit_full_chain_at(Path::new(&self.file_path));
        let archives_dir = self.archives_dir();
        if !archives_dir.exists() {
            return ArchiveChainAuditReport {
                chain_intact: active_report.chain_intact,
                failure_reason: active_report.failure_reason.clone(),
                active_report,
                archive_count: 0,
                archived_entries_total: 0,
                all_archives_intact: true,
            };
        }

        let archives = self.list_archive_files_sorted(&archives_dir);
        let mut archived_entries_total = 0usize;
        let mut prev_sha: Option<String> = None;
        let mut last_closing_root: Option<String> = None;

        for arch_path in &archives {
            let fname = arch_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            let seg_report = self.audit_full_chain_at(arch_path);
            if !seg_report.chain_intact {
                return ArchiveChainAuditReport {
                    active_report,
                    archive_count: archives.len(),
                    archived_entries_total,
                    all_archives_intact: false,
                    chain_intact: false,
                    failure_reason: Some(format!(
                        "Archived segment '{}' failed audit: {}",
                        fname,
                        seg_report.failure_reason.unwrap_or_default()
                    )),
                };
            }
            archived_entries_total += seg_report.total_entries;

            let man_path = archives_dir.join(format!("{}.manifest.json", fname));
            let Ok(man_bytes) = fs::read(&man_path) else {
                return ArchiveChainAuditReport {
                    active_report,
                    archive_count: archives.len(),
                    archived_entries_total,
                    all_archives_intact: false,
                    chain_intact: false,
                    failure_reason: Some(format!(
                        "Missing manifest for archived segment '{}'",
                        fname
                    )),
                };
            };
            let Ok(man) = serde_json::from_slice::<LedgerArchiveManifest>(&man_bytes) else {
                return ArchiveChainAuditReport {
                    active_report,
                    archive_count: archives.len(),
                    archived_entries_total,
                    all_archives_intact: false,
                    chain_intact: false,
                    failure_reason: Some(format!(
                        "Corrupted manifest for archived segment '{}'",
                        fname
                    )),
                };
            };
            let Ok(raw_seg) = fs::read(arch_path) else {
                return ArchiveChainAuditReport {
                    active_report,
                    archive_count: archives.len(),
                    archived_entries_total,
                    all_archives_intact: false,
                    chain_intact: false,
                    failure_reason: Some(format!("Cannot read archived segment '{}'", fname)),
                };
            };
            let actual_sha = sha256_hex(&raw_seg);
            if actual_sha != man.segment_sha256 || man.prev_archive_sha256 != prev_sha {
                return ArchiveChainAuditReport {
                    active_report,
                    archive_count: archives.len(),
                    archived_entries_total,
                    all_archives_intact: false,
                    chain_intact: false,
                    failure_reason: Some(format!(
                        "Archived segment '{}' SHA-256 or continuity mismatch",
                        fname
                    )),
                };
            }
            let canonical_msg = Self::canonical_archive_manifest_bytes(
                &man.archive_filename,
                &man.segment_sha256,
                &man.closing_root_hash,
                man.prev_archive_sha256.as_deref(),
                man.entry_count,
                man.created_at_ms,
            );
            if man.context != String::from_utf8_lossy(LEDGER_ARCHIVE_CONTEXT)
                || !self.verify_bytes_with_keystore_ctx(
                    &man.kid,
                    &man.algorithm,
                    LEDGER_ARCHIVE_CONTEXT,
                    &canonical_msg,
                    &man.signature_b64,
                )
            {
                return ArchiveChainAuditReport {
                    active_report,
                    archive_count: archives.len(),
                    archived_entries_total,
                    all_archives_intact: false,
                    chain_intact: false,
                    failure_reason: Some(format!(
                        "Archived manifest ML-DSA-65 signature invalid for '{}'",
                        fname
                    )),
                };
            }
            prev_sha = Some(actual_sha);
            last_closing_root = Some(man.closing_root_hash);
        }

        // Verify active ledger starts with LEDGER_ARCHIVE_CHECKPOINT linking newest archive
        if let (Some(expected_sha), Some(expected_root)) = (prev_sha, last_closing_root) {
            let active_first = File::open(&self.file_path)
                .ok()
                .and_then(|f| BufReader::new(f).lines().next())
                .and_then(Result::ok)
                .unwrap_or_default();
            let sha_marker = format!("prev_sha256={}", expected_sha);
            let root_marker = format!("prev_closing_root={}", expected_root);
            if !active_first.contains("LEDGER_ARCHIVE_CHECKPOINT")
                || !active_first.contains(&sha_marker)
                || !active_first.contains(&root_marker)
            {
                return ArchiveChainAuditReport {
                    active_report,
                    archive_count: archives.len(),
                    archived_entries_total,
                    all_archives_intact: true,
                    chain_intact: false,
                    failure_reason: Some(
                        "Active ledger missing matching LEDGER_ARCHIVE_CHECKPOINT continuity link"
                            .to_string(),
                    ),
                };
            }
        }

        ArchiveChainAuditReport {
            chain_intact: active_report.chain_intact,
            failure_reason: active_report.failure_reason.clone(),
            active_report,
            archive_count: archives.len(),
            archived_entries_total,
            all_archives_intact: true,
        }
    }

    fn append_signed_body(&mut self, entry_body: &str) -> Result<(), std::io::Error> {
        let lock = LEDGER_DISK_LOCK.get_or_init(|| StdMutex::new(()));
        let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());

        self.archive_segment_if_needed(false, "size-limit")
            .map_err(std::io::Error::other)?;

        let (signed_payload, sig_b64) = self
            .sign_entry_text(entry_body)
            .map_err(std::io::Error::other)?;

        let mut file = open_no_follow_append(Path::new(&self.file_path), 0o600, false)
            .map_err(std::io::Error::other)?;

        writeln!(file, "{} | SIG:{}", signed_payload, sig_b64)?;
        file.sync_all()?;
        Ok(())
    }

    /// Append a key-lifecycle audit event (rotation, revocation, migration).
    pub fn append_key_event(
        &mut self,
        action: &str,
        subject_kid: &str,
        detail: &str,
    ) -> Result<String, std::io::Error> {
        let timestamp = now_millis();
        let action_s = sanitize_ledger_field(action);
        let kid_s = sanitize_ledger_field(subject_kid);
        let detail_s = sanitize_ledger_field(detail);

        let payload = format!(
            "{}_KEY-EVENT_{}_{}_{}",
            timestamp, action_s, kid_s, detail_s
        );
        let hash = self.chain_hash(&payload);
        let entry_body = format!(
            "{} | {} | KEY-EVENT | Action: {} | SubjectKID: {} | Detail: {}",
            timestamp, hash, action_s, kid_s, detail_s
        );
        self.append_signed_body(&entry_body)?;
        Ok(hash)
    }

    /// Append a break-glass (emergency override) entry to the ledger.
    pub fn append_break_glass(
        &mut self,
        operator: &str,
        reason: &str,
        target_ip: &str,
    ) -> Result<String, std::io::Error> {
        let timestamp = now_millis();
        let op_s = sanitize_ledger_field(operator);
        let reason_s = sanitize_ledger_field(reason);
        let target_s = sanitize_ledger_field(target_ip);

        let payload = format!(
            "{}_BREAK-GLASS_{}_{}_{}",
            timestamp, op_s, reason_s, target_s
        );
        let hash = self.chain_hash(&payload);

        let entry_body = format!(
            "{} | {} | BREAK-GLASS | Operator: {} | Reason: {} | Target: {}",
            timestamp, hash, op_s, reason_s, target_s
        );
        self.append_signed_body(&entry_body)?;
        Ok(hash)
    }

    /// Rotate the active ML-DSA-65 signing keypair.
    /// The previous active key is retained in `Retired` status so historical
    /// entries remain verifiable. Records a signed `KEY_ROTATION` entry.
    pub fn rotate_key(&mut self, reason: &str) -> Result<String, String> {
        let now = now_millis();
        let (new_rec, new_pk, new_sk) = generate_mldsa65_record_and_persist(&self.key_dir)?;
        let new_kid = new_rec.kid.clone();
        let old_kid = self.active_kid.clone();

        for rec in &mut self.manifest.keys {
            if rec.kid == old_kid && rec.status == KeyStatus::Active {
                rec.status = KeyStatus::Retired;
                rec.retired_at_ms = Some(now);
            }
        }
        self.manifest.active_kid = Some(new_kid.clone());
        self.manifest.keys.push(new_rec);
        save_manifest(&self.key_dir, &self.manifest)?;

        self.active_kid = new_kid.clone();
        self.signing_pk = new_pk;
        self.signing_sk = new_sk;

        self.append_key_event(
            "KEY_ROTATION",
            &new_kid,
            &format!("Rotated from {} ({})", old_kid, reason),
        )
        .map_err(|e| format!("Key rotated to {} but failed logging event: {}", new_kid, e))?;

        Ok(new_kid)
    }

    /// Revoke a key by ID. If revoking the currently active key, automatically
    /// rotates to a fresh ML-DSA-65 keypair first so ledger continuity persists,
    /// wipes/deletes the revoked private key file, and records `KEY_REVOCATION`.
    pub fn revoke_key(&mut self, kid: &str, reason: &str) -> Result<Option<String>, String> {
        let idx = self
            .manifest
            .keys
            .iter()
            .position(|k| k.kid == kid)
            .ok_or_else(|| format!("Key ID '{}' not found in keystore", kid))?;

        if self.manifest.keys[idx].status == KeyStatus::Revoked {
            return Err(format!("Key ID '{}' is already revoked", kid));
        }

        let mut replacement_kid = None;
        if self.active_kid == kid {
            let new_kid = self.rotate_key(&format!(
                "Replacement after revocation of {}: {}",
                kid, reason
            ))?;
            replacement_kid = Some(new_kid);
        }

        let rev_idx = self
            .manifest
            .keys
            .iter()
            .position(|k| k.kid == kid)
            .ok_or_else(|| "Revoked key vanished from manifest".to_string())?;

        // Delete private key material from disk for the revoked key
        if let Some(sec_rel) = self.manifest.keys[rev_idx].secret_key_file.take() {
            let sec_path = self.key_dir.join(KEYS_SUBDIR).join(sec_rel);
            if sec_path.exists() {
                if let Ok(len) = fs::metadata(&sec_path).map(|m| m.len() as usize) {
                    let zeros = vec![0u8; len];
                    let _ = fs::write(&sec_path, &zeros);
                }
                let _ = fs::remove_file(&sec_path);
            }
        }

        self.manifest.keys[rev_idx].status = KeyStatus::Revoked;
        self.manifest.keys[rev_idx].revoked_at_ms = Some(now_millis());
        self.manifest.keys[rev_idx].revocation_reason = Some(reason.to_string());
        save_manifest(&self.key_dir, &self.manifest)?;

        self.append_key_event("KEY_REVOCATION", kid, reason)
            .map_err(|e| format!("Key revoked but failed logging event: {}", e))?;

        Ok(replacement_kid)
    }

    /// Export public key metadata & base64 public key (defaults to active key).
    /// Strictly never includes private key material.
    pub fn export_public_key(&self, kid: Option<&str>) -> Result<PublicKeyExport, String> {
        let target_kid = kid.unwrap_or(&self.active_kid);
        let rec = self
            .manifest
            .keys
            .iter()
            .find(|k| k.kid == target_kid)
            .ok_or_else(|| format!("Key ID '{}' not found in keystore", target_kid))?;

        Ok(PublicKeyExport {
            format: String::from("N3XA-PUBKEY-v1"),
            kid: rec.kid.clone(),
            algorithm: rec.algorithm.clone(),
            status: rec.status.clone(),
            created_at_ms: rec.created_at_ms,
            expires_at_ms: rec.expires_at_ms,
            sha256_fingerprint: rec.sha256_fingerprint.clone(),
            public_key_b64: rec.public_key_b64.clone(),
        })
    }

    /// Register a trusted public key (e.g., from an exported JSON bundle) for
    /// read-only verification / disaster-recovery inspection.
    pub fn import_public_key_export(&mut self, export: PublicKeyExport) -> Result<(), String> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let pk_bytes = b64
            .decode(export.public_key_b64.trim())
            .map_err(|_| "Invalid base64 public key in export".to_string())?;
        if sha256_hex(&pk_bytes) != export.sha256_fingerprint {
            return Err("Public key SHA-256 fingerprint mismatch".to_string());
        }
        let expected_kid = compute_kid(&export.algorithm, &pk_bytes);
        if expected_kid != export.kid {
            return Err(format!(
                "Key ID mismatch: expected {}, got {}",
                expected_kid, export.kid
            ));
        }

        if let SignatureAlgorithm::MlDsa65 = export.algorithm {
            let arr: [u8; ml_dsa_65::PK_LEN] = pk_bytes
                .try_into()
                .map_err(|_| "Invalid ML-DSA-65 public key length".to_string())?;
            ml_dsa_65::PublicKey::try_from_bytes(arr)
                .map_err(|e| format!("Invalid ML-DSA-65 public key: {}", e))?;
        }

        if self.manifest.keys.iter().any(|k| k.kid == export.kid) {
            return Ok(());
        }

        self.manifest.keys.push(KeyRecord {
            kid: export.kid,
            algorithm: export.algorithm,
            status: KeyStatus::Retired,
            created_at_ms: export.created_at_ms,
            expires_at_ms: export.expires_at_ms,
            retired_at_ms: Some(now_millis()),
            revoked_at_ms: None,
            revocation_reason: None,
            public_key_b64: export.public_key_b64,
            sha256_fingerprint: export.sha256_fingerprint,
            secret_key_file: None,
            encrypted: false,
        });
        save_manifest(&self.key_dir, &self.manifest)
    }

    pub fn active_kid(&self) -> &str {
        &self.active_kid
    }

    pub fn keystore_manifest(&self) -> &KeystoreManifest {
        &self.manifest
    }

    /// Get the most recent N entries with verification status (for the dashboard API).
    pub fn get_recent_entries(&self, count: usize) -> Vec<LedgerEntryInfo> {
        let count = count.clamp(1, 100);
        let mut entries = Vec::new();

        let file = match File::open(&self.file_path) {
            Ok(f) => f,
            Err(_) => return entries,
        };
        let file_len = match file.metadata() {
            Ok(m) => m.len(),
            Err(_) => return entries,
        };
        if file_len == 0 {
            return entries;
        }

        use std::io::{Seek, SeekFrom};
        let mut reader = BufReader::new(file);
        // ML-DSA-65 signatures are ~4.5KB base64; read up to (count + 10) * 6144 bytes.
        let bytes_to_read = std::cmp::min(file_len, ((count as u64) + 10) * 6144);
        let start_pos = file_len - bytes_to_read;
        let _ = reader.seek(SeekFrom::Start(start_pos));

        let mut lines = Vec::new();
        if start_pos > 0 {
            let mut discard = String::new();
            let _ = reader.read_line(&mut discard);
        }

        for line in reader.lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                lines.push(trimmed.to_string());
            }
        }

        let total_avail = lines.len();
        let take_count = std::cmp::min(count, total_avail);
        let skip_count = total_avail - take_count;

        for (idx, line) in lines.into_iter().skip(skip_count).enumerate() {
            let result = self.verify_entry(&line);
            let display_content = if let Some(sig_idx) = line.find(" | SIG:") {
                line[..sig_idx].to_string()
            } else {
                line.to_string()
            };
            entries.push(LedgerEntryInfo {
                line_number: idx + 1,
                content: display_content,
                status: result.status_label().to_string(),
                is_break_glass: line.contains("BREAK-GLASS"),
            });
        }

        entries
    }
}

// ---------------------------------------------------------------------------
// PyO3 methods (exposed to Python via the n3xa_core module)
// ---------------------------------------------------------------------------
#[pymethods]
impl MerkleTreeLedger {
    #[new]
    pub fn new(path: String) -> PyResult<Self> {
        Self::try_new(path).map_err(pyo3::exceptions::PyRuntimeError::new_err)
    }

    /// Append a standard security event to the ledger (hash-chained + ML-DSA-65 signed).
    pub fn append_event(
        &mut self,
        src_ip: &str,
        zta_score: f64,
        confidence: f64,
    ) -> PyResult<String> {
        let timestamp = now_millis();
        let ip_s = sanitize_ledger_field(src_ip);
        let zta_str = format!("{:.4}", zta_score);
        let conf_str = format!("{:.4}", confidence);

        let payload = format!("{}_{}_{}_{}", timestamp, ip_s, zta_str, conf_str);
        let lock = LEDGER_DISK_LOCK.get_or_init(|| StdMutex::new(()));
        let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());

        self.archive_segment_if_needed(false, "size-limit")
            .map_err(pyo3::exceptions::PyIOError::new_err)?;

        let hash = self.chain_hash(&payload);

        let entry_body = format!(
            "{} | {} | IP: {} | ZTA: {} | Conf: {}",
            timestamp, hash, ip_s, zta_str, conf_str
        );

        let (signed_payload, sig_b64) = self
            .sign_entry_text(&entry_body)
            .map_err(pyo3::exceptions::PyRuntimeError::new_err)?;

        let mut file = open_no_follow_append(Path::new(&self.file_path), 0o600, false)
            .map_err(pyo3::exceptions::PyIOError::new_err)?;

        writeln!(file, "{} | SIG:{}", signed_payload, sig_b64)
            .and_then(|_| file.sync_all())
            .map_err(|e| pyo3::exceptions::PyIOError::new_err(e.to_string()))?;

        Ok(hash)
    }

    pub fn active_key_id(&self) -> String {
        self.active_kid.clone()
    }

    pub fn rotate_signing_key(&mut self, reason: &str) -> PyResult<String> {
        self.rotate_key(reason)
            .map_err(pyo3::exceptions::PyRuntimeError::new_err)
    }

    pub fn revoke_signing_key(&mut self, kid: &str, reason: &str) -> PyResult<Option<String>> {
        self.revoke_key(kid, reason)
            .map_err(pyo3::exceptions::PyRuntimeError::new_err)
    }

    #[pyo3(signature = (kid=None))]
    pub fn export_public_key_json(&self, kid: Option<&str>) -> PyResult<String> {
        let export = self
            .export_public_key(kid)
            .map_err(pyo3::exceptions::PyRuntimeError::new_err)?;
        serde_json::to_string_pretty(&export)
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
    }

    pub fn keystore_status_json(&self) -> PyResult<String> {
        serde_json::to_string_pretty(&self.manifest)
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
    }

    pub fn audit_ledger_json(&self) -> PyResult<String> {
        let report = self.audit_full_chain();
        serde_json::to_string_pretty(&report)
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
    }

    pub fn sign_ruleset(&self, rules_path: &str) -> PyResult<String> {
        let bundle = crate::rules::sign_ruleset_file(Path::new(rules_path), self)
            .map_err(pyo3::exceptions::PyRuntimeError::new_err)?;
        serde_json::to_string_pretty(&bundle)
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
    }
}

// ---------------------------------------------------------------------------
// Tests — isolated temp directories, ML-DSA-65, rotation, revocation,
// encryption, legacy Dilithium3 verification, and tamper detection
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;

    fn setup_test_ledger(name: &str) -> (MerkleTreeLedger, String) {
        std::env::set_var("N3XA_ENV", "development");
        std::env::remove_var("N3XA_KEY_PASSPHRASE");
        std::env::remove_var("N3XA_ALLOW_UNENCRYPTED_KEYS");
        let test_dir = format!("target/test_ledger_{}_{}", name, std::process::id());
        let _ = fs::remove_dir_all(&test_dir);
        crate::security_acl::ensure_secure_dir(Path::new(&test_dir)).expect("secure test dir");
        let log_path = format!("{}/test.log", test_dir);
        let ledger = MerkleTreeLedger::try_new(log_path).expect("test ledger init failed");
        (ledger, test_dir)
    }

    fn cleanup_test(test_dir: &str) {
        let _ = fs::remove_dir_all(test_dir);
    }

    #[test]
    fn test_sign_verify_roundtrip() {
        let _guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (mut ledger, test_dir) = setup_test_ledger("sv_roundtrip");

        ledger
            .append_break_glass("admin", "routine test", "10.0.0.1")
            .unwrap();
        ledger
            .append_event("198.51.100.10", 0.1512345, 92.34567)
            .unwrap();
        ledger
            .append_break_glass("admin", "incident", "10.0.0.3")
            .unwrap();

        let results = ledger.verify_all();
        assert_eq!(results.len(), 3);
        for (line_num, result) in &results {
            assert_eq!(
                *result,
                VerifyResult::Valid,
                "Line {} should verify as Valid, got {:?}",
                line_num,
                result
            );
        }

        let audit = ledger.audit_full_chain();
        assert!(
            audit.chain_intact,
            "Full audit including append_event floats must succeed: {:?}",
            audit.failure_reason
        );
        assert_eq!(audit.total_entries, 3);
        assert_eq!(audit.valid_entries, 3);

        cleanup_test(&test_dir);
    }

    #[test]
    fn test_tamper_detection() {
        let _guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (mut ledger, test_dir) = setup_test_ledger("tamper_det");

        ledger
            .append_break_glass("admin", "test entry one", "1.2.3.4")
            .unwrap();
        ledger
            .append_break_glass("admin", "test entry two", "5.6.7.8")
            .unwrap();

        let log_file = format!("{}/test.log", test_dir);
        let content = fs::read_to_string(&log_file).unwrap();
        let mut lines: Vec<String> = content.lines().map(String::from).collect();
        assert!(lines.len() >= 2);

        lines[0] = lines[0].replace("1.2.3.4", "HACKED_IP");
        fs::write(&log_file, lines.join("\n") + "\n").unwrap();

        let results = ledger.verify_all();
        assert_eq!(results[0].1, VerifyResult::TamperedSignature);
        assert_eq!(results[1].1, VerifyResult::Valid);

        cleanup_test(&test_dir);
    }

    #[test]
    fn test_chain_audit_tamper_detection() {
        let _guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (mut ledger, test_dir) = setup_test_ledger("audit_tamper");

        ledger
            .append_break_glass("admin", "init", "10.0.0.1")
            .unwrap();
        ledger
            .append_break_glass("admin", "step2", "10.0.0.2")
            .unwrap();
        ledger
            .append_break_glass("admin", "step3", "10.0.0.3")
            .unwrap();

        let audit_ok = ledger.audit_full_chain();
        assert!(audit_ok.chain_intact);
        assert_eq!(audit_ok.total_entries, 3);

        let log_file = format!("{}/test.log", test_dir);
        let content = fs::read_to_string(&log_file).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        let tampered_content = format!("{}\n{}\n", lines[0], lines[2]);
        fs::write(&log_file, tampered_content).unwrap();

        let audit_tampered = ledger.audit_full_chain();
        assert!(!audit_tampered.chain_intact);
        assert_eq!(audit_tampered.failure_line, Some(2));

        cleanup_test(&test_dir);
    }

    #[test]
    fn test_chain_reconstruction_across_restarts() {
        let _guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (mut ledger1, test_dir) = setup_test_ledger("restart_chain");
        let _hash1 = ledger1
            .append_break_glass("admin", "entry1", "10.0.0.1")
            .unwrap();
        let hash2 = ledger1
            .append_break_glass("admin", "entry2", "10.0.0.2")
            .unwrap();

        let log_file = format!("{}/test.log", test_dir);
        let mut ledger2 = MerkleTreeLedger::try_new(log_file).unwrap();
        assert_eq!(ledger2.current_root_hash, hash2);

        let hash3 = ledger2
            .append_break_glass("admin", "entry3", "10.0.0.3")
            .unwrap();
        assert_ne!(hash3, hash2);

        let audit = ledger2.audit_full_chain();
        assert!(
            audit.chain_intact,
            "Chain across restart must stay intact: {:?}",
            audit.failure_reason
        );
        assert_eq!(audit.total_entries, 3);

        cleanup_test(&test_dir);
    }

    #[test]
    fn test_bounded_recent_entries_read() {
        let _guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (mut ledger, test_dir) = setup_test_ledger("bounded_read");
        for i in 0..25 {
            ledger
                .append_break_glass("admin", &format!("action_{}", i), "10.0.0.1")
                .unwrap();
        }

        let recent = ledger.get_recent_entries(5);
        assert_eq!(recent.len(), 5);
        assert!(recent.last().unwrap().content.contains("action_24"));

        cleanup_test(&test_dir);
    }

    #[test]
    fn test_key_rotation_preserves_historical_verification() {
        let _guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (mut ledger, test_dir) = setup_test_ledger("rotation");

        let kid1 = ledger.active_kid().to_string();
        ledger
            .append_break_glass("admin", "before rotation", "10.0.0.1")
            .unwrap();

        let kid2 = ledger.rotate_key("scheduled 90-day rotation").unwrap();
        assert_ne!(kid1, kid2);
        ledger
            .append_break_glass("admin", "after rotation", "10.0.0.2")
            .unwrap();

        let results = ledger.verify_all();
        assert_eq!(results.len(), 3); // entry1 + KEY_ROTATION + entry2
        assert_eq!(results[0].1, VerifyResult::ValidRetiredKey);
        assert_eq!(results[1].1, VerifyResult::Valid);
        assert_eq!(results[2].1, VerifyResult::Valid);

        let audit = ledger.audit_full_chain();
        assert!(
            audit.chain_intact,
            "Rotation must preserve full chain audit: {:?}",
            audit.failure_reason
        );
        assert_eq!(audit.valid_entries, 3);

        cleanup_test(&test_dir);
    }

    #[test]
    fn test_key_revocation_deletes_secret_and_marks_status() {
        let _guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (mut ledger, test_dir) = setup_test_ledger("revocation");

        let kid1 = ledger.active_kid().to_string();
        ledger
            .append_break_glass("admin", "pre-revocation event", "10.0.0.1")
            .unwrap();

        let replacement = ledger
            .revoke_key(&kid1, "suspected host compromise")
            .unwrap();
        assert!(replacement.is_some());
        let kid2 = replacement.unwrap();
        assert_ne!(kid1, kid2);

        let rev_rec = ledger
            .keystore_manifest()
            .keys
            .iter()
            .find(|k| k.kid == kid1)
            .unwrap();
        assert_eq!(rev_rec.status, KeyStatus::Revoked);
        assert!(rev_rec.secret_key_file.is_none());
        assert!(!Path::new(&test_dir)
            .join(KEYS_SUBDIR)
            .join(format!("{}.sec", kid1))
            .exists());

        // Pre-revocation event still links cleanly, while post-revocation events use kid2
        let audit = ledger.audit_full_chain();
        assert!(
            audit.chain_intact,
            "Audit after active key revocation+rotation: {:?}",
            audit.failure_reason
        );

        cleanup_test(&test_dir);
    }

    #[test]
    fn test_encrypted_key_storage_and_passphrase_protection() {
        let _guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let test_dir = format!("target/test_ledger_enc_{}", std::process::id());
        let _ = fs::remove_dir_all(&test_dir);
        let log_path = format!("{}/test.log", test_dir);

        std::env::set_var("N3XA_ENV", "development");
        std::env::set_var("N3XA_KEY_PASSPHRASE", "super-strong-pqc-passphrase-2026!");
        {
            let mut ledger = MerkleTreeLedger::try_new(log_path.clone()).unwrap();
            assert!(ledger.keystore_manifest().keys[0].encrypted);
            ledger
                .append_break_glass("admin", "encrypted key test", "10.0.0.5")
                .unwrap();
        }

        // Loading without passphrase must fail closed
        std::env::remove_var("N3XA_KEY_PASSPHRASE");
        assert!(MerkleTreeLedger::try_new(log_path.clone()).is_err());

        // Loading with wrong passphrase must fail closed
        std::env::set_var("N3XA_KEY_PASSPHRASE", "wrong-passphrase");
        assert!(MerkleTreeLedger::try_new(log_path.clone()).is_err());

        // Loading with correct passphrase succeeds and verifies chain
        std::env::set_var("N3XA_ENV", "development");
        std::env::set_var("N3XA_KEY_PASSPHRASE", "super-strong-pqc-passphrase-2026!");
        let ledger2 = MerkleTreeLedger::try_new(log_path).unwrap();
        assert!(ledger2.audit_full_chain().chain_intact);

        std::env::remove_var("N3XA_KEY_PASSPHRASE");
        cleanup_test(&test_dir);
    }

    #[test]
    fn test_corrupted_keystore_fails_closed() {
        let _guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (_ledger, test_dir) = setup_test_ledger("corrupt_ks");
        let log_path = format!("{}/test.log", test_dir);
        let ks_path = Path::new(&test_dir).join(KEYSTORE_FILENAME);
        fs::write(&ks_path, b"{ corrupted json").unwrap();

        let res = MerkleTreeLedger::try_new(log_path);
        assert!(
            res.is_err(),
            "Corrupted keystore must fail closed instead of silently regenerating"
        );

        cleanup_test(&test_dir);
    }

    #[test]
    fn test_public_key_export_contains_no_secret_material() {
        let _guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (ledger, test_dir) = setup_test_ledger("export_pk");
        let export = ledger.export_public_key(None).unwrap();
        let json = serde_json::to_string(&export).unwrap();
        assert_eq!(export.algorithm, SignatureAlgorithm::MlDsa65);
        assert!(!json.contains("secret_key"));
        assert_eq!(export.kid, ledger.active_kid());

        cleanup_test(&test_dir);
    }

    #[cfg(feature = "legacy-dilithium3")]
    #[test]
    fn test_legacy_dilithium3_v100_migration_and_verification() {
        use pqcrypto_traits::sign::SecretKey as _;
        let _guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let test_dir = format!("target/test_ledger_legacy_{}", std::process::id());
        let _ = fs::remove_dir_all(&test_dir);
        crate::security_acl::ensure_secure_dir(Path::new(&test_dir)).unwrap();

        // Simulate an existing v1.0.0 Dilithium3 keypair and ledger entry
        let (legacy_pk, legacy_sk) = dilithium3::keypair();
        fs::write(
            format!("{}/n3xa_ledger_key.pub", test_dir),
            legacy_pk.as_bytes(),
        )
        .unwrap();
        fs::write(
            format!("{}/n3xa_ledger_key.sec", test_dir),
            legacy_sk.as_bytes(),
        )
        .unwrap();

        let ts = 1700000000000u64;
        let payload = format!("{}_BREAK-GLASS_admin_v1.0.0 legacy_10.0.0.9", ts);
        let mut h = Sha256::new();
        h.update(b"GENESIS");
        h.update(payload.as_bytes());
        let entry_hash = format!("{:x}", h.finalize());
        let entry_text = format!(
            "{} | {} | BREAK-GLASS | Operator: admin | Reason: v1.0.0 legacy | Target: 10.0.0.9",
            ts, entry_hash
        );
        let sig = dilithium3::detached_sign(entry_text.as_bytes(), &legacy_sk);
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.as_bytes());

        let log_path = format!("{}/test.log", test_dir);
        fs::write(&log_path, format!("{} | SIG:{}\n", entry_text, sig_b64)).unwrap();

        // Migrate and append new FIPS 204 ML-DSA-65 entry
        std::env::set_var("N3XA_ENV", "development");
        std::env::remove_var("N3XA_KEY_PASSPHRASE");
        let mut ledger = MerkleTreeLedger::try_new(log_path).unwrap();
        ledger
            .append_break_glass("admin", "v1.0.1 entry", "10.0.0.10")
            .unwrap();

        let results = ledger.verify_all();
        assert_eq!(results.len(), 3); // legacy + KEY_MIGRATION + v1.0.1 entry
        assert_eq!(results[0].1, VerifyResult::ValidLegacyDilithium3);
        assert_eq!(results[1].1, VerifyResult::Valid);
        assert_eq!(results[2].1, VerifyResult::Valid);

        let audit = ledger.audit_full_chain();
        assert!(
            audit.chain_intact,
            "Migrated v1.0.0 -> v1.0.1 ledger must verify intact: {:?}",
            audit.failure_reason
        );

        cleanup_test(&test_dir);
    }

    #[test]
    fn test_production_rejects_unencrypted_key_without_explicit_opt_in_aud_v101_006() {
        let _guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let test_dir = format!("target/test_ledger_prod_enc_{}", std::process::id());
        let _ = fs::remove_dir_all(&test_dir);
        let log_path = format!("{}/test.log", test_dir);

        std::env::set_var("N3XA_ENV", "production");
        std::env::remove_var("N3XA_KEY_PASSPHRASE");
        std::env::remove_var("N3XA_ALLOW_UNENCRYPTED_KEYS");
        assert!(
            MerkleTreeLedger::try_new(log_path.clone()).is_err(),
            "Production mode must refuse unencrypted private keys unless explicitly opted in"
        );

        std::env::set_var("N3XA_ALLOW_UNENCRYPTED_KEYS", "true");
        let ledger = MerkleTreeLedger::try_new(log_path).unwrap();
        assert!(!ledger.keystore_manifest().keys[0].encrypted);

        std::env::remove_var("N3XA_ALLOW_UNENCRYPTED_KEYS");
        std::env::remove_var("N3XA_ENV");
        cleanup_test(&test_dir);
    }

    #[cfg(unix)]
    #[test]
    fn test_permissive_secret_file_fails_closed_aud_v101_006() {
        use std::os::unix::fs::PermissionsExt;
        let _guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (ledger, test_dir) = setup_test_ledger("perm_fail");
        let log_path = format!("{}/test.log", test_dir);
        let sec_name = ledger.keystore_manifest().keys[0]
            .secret_key_file
            .clone()
            .unwrap();
        let sec_path = Path::new(&test_dir).join(KEYS_SUBDIR).join(sec_name);
        fs::set_permissions(&sec_path, fs::Permissions::from_mode(0o644)).unwrap();

        assert!(
            MerkleTreeLedger::try_new(log_path).is_err(),
            "Permissive secret file must fail closed instead of silently chmodding"
        );
        std::env::remove_var("N3XA_ENV");
        cleanup_test(&test_dir);
    }

    #[test]
    fn test_re_signed_chain_break_counts_tampered_aud_v101_007() {
        let _guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (mut ledger, test_dir) = setup_test_ledger("resigned_break");
        let log_path = format!("{}/test.log", test_dir);

        ledger
            .append_break_glass("admin", "entry1", "10.0.0.1")
            .unwrap();
        ledger
            .append_break_glass("admin", "entry2", "10.0.0.2")
            .unwrap();

        // Forge a line signed validly with the active key but breaking previous hash
        let fake_ts = 1799999999999u64;
        let fake_hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let forged_body = format!(
            "{} | {} | BREAK-GLASS | Operator: admin | Reason: injected | Target: 10.0.0.9",
            fake_ts, fake_hash
        );
        let (signed_payload, sig_b64) = ledger.sign_entry_text(&forged_body).unwrap();
        let mut content = fs::read_to_string(&log_path).unwrap();
        content.push_str(&format!("{} | SIG:{}\n", signed_payload, sig_b64));
        fs::write(&log_path, content).unwrap();

        let report = ledger.audit_full_chain();
        assert!(!report.chain_intact);
        assert_eq!(report.tampered_entries, 1);
        assert_eq!(report.valid_entries, 2);

        std::env::remove_var("N3XA_ENV");
        cleanup_test(&test_dir);
    }

    #[test]
    fn test_authenticated_ledger_archival_and_tamper_detection_aud_v101r_003() {
        let _guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (mut ledger, test_dir) = setup_test_ledger("archival");
        let log_path = format!("{}/test.log", test_dir);

        // Append initial events and explicitly archive
        ledger
            .append_break_glass("admin", "pre-archive-1", "10.0.0.1")
            .unwrap();
        ledger.append_event("198.51.100.11", 0.25, 91.0).unwrap();

        let manifest1 = ledger
            .archive_active_ledger("scheduled-test")
            .expect("explicit ledger archival should succeed")
            .expect("archive manifest should be emitted");
        assert_eq!(manifest1.entry_count, 3); // 2 entries + LEDGER_ARCHIVE_SEAL

        // Append post-archive event and trigger automatic size-based rotation
        ledger
            .append_break_glass("admin", "post-archive-1", "10.0.0.2")
            .unwrap();
        std::env::set_var("N3XA_LEDGER_MAX_BYTES", "1");
        ledger.append_event("198.51.100.12", 0.35, 92.0).unwrap();
        std::env::remove_var("N3XA_LEDGER_MAX_BYTES");

        // Reopen ledger cleanly across restarts & verify full multi-segment chain
        let reopened = MerkleTreeLedger::try_new(log_path.clone()).unwrap();
        let report = reopened.audit_chain_with_archives();
        assert!(
            report.chain_intact,
            "Multi-segment archived ledger must verify cleanly: {:?}",
            report.failure_reason
        );
        assert!(report.all_archives_intact);
        assert_eq!(report.archive_count, 2);
        assert!(report.active_report.chain_intact);

        // Tamper first archived manifest -> must fail closed
        let manifest_path = Path::new(&test_dir)
            .join(LEDGER_ARCHIVES_SUBDIR)
            .join(format!("{}.manifest.json", manifest1.archive_filename));
        let raw_m = fs::read_to_string(&manifest_path).unwrap();
        fs::write(
            &manifest_path,
            raw_m.replace("\"entry_count\": 3", "\"entry_count\": 99"),
        )
        .unwrap();
        let tampered_report = reopened.audit_chain_with_archives();
        assert!(!tampered_report.chain_intact);
        assert!(!tampered_report.all_archives_intact);

        // Restore manifest, tamper active checkpoint link -> must fail continuity verification
        fs::write(&manifest_path, raw_m).unwrap();
        let active_content = fs::read_to_string(&log_path).unwrap();
        let corrupted = active_content.replace("prev_sha256=", "prev_sha256=deadbeef");
        fs::write(&log_path, corrupted).unwrap();
        let broken_link = MerkleTreeLedger::try_new(log_path)
            .unwrap()
            .audit_chain_with_archives();
        assert!(!broken_link.chain_intact);

        std::env::remove_var("N3XA_ENV");
        std::env::remove_var("N3XA_LEDGER_MAX_BYTES");
        cleanup_test(&test_dir);
    }
}
