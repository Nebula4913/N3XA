//! JWT authentication and Argon2id administrator credential lifecycle for N3XA.
//!
//! Security properties:
//! - Uses `jsonwebtoken` v10.4+ (patched against CVE-2026-25537) backed by an
//!   explicit `ring::hmac::HMAC_SHA256` `CryptoProvider` restricted strictly to `HS256`.
//! - Enforces `alg = HS256`, `iss = "n3xa-core"`, `aud = "n3xa-soc"`, `exp` (`leeway = 0`),
//!   and `sub` claims on every decode.
//! - Rejects missing, short (< 32 chars), or `.env.example` placeholder JWT secrets.
//! - Hashes administrator passwords with Argon2id (random 128-bit OS RNG salt) and
//!   never ships or falls back to any hardcoded password (`n3xa-dev-admin` removed).

use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use jsonwebtoken::{
    crypto::{CryptoProvider, JwkUtils, JwtSigner, JwtVerifier},
    decode, encode,
    errors::ErrorKind as JwtErrorKind,
    Algorithm, DecodingKey, EncodingKey, Header, Validation,
};
use rand_core::{OsRng, RngCore};
use ring::hmac;
use serde::{Deserialize, Serialize};
use signature::{Signer, Verifier};
use std::path::{Path, PathBuf};
use std::sync::{Mutex as StdMutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

use crate::security_acl::{
    ensure_secure_dir, verify_secret_file_permissions, write_restricted_atomic,
};

const PLACEHOLDER_SECRET: &str = "replace_with_a_secure_random_64_character_hex_secret_here";
pub const JWT_ISSUER: &str = "n3xa-core";
pub const JWT_AUDIENCE: &str = "n3xa-soc";
pub const DEFAULT_AUTH_FILENAME: &str = "n3xa_auth.json";
pub const MIN_ADMIN_PASSWORD_LEN: usize = 12;

const WEAK_PASSWORDS: &[&str] = &[
    "n3xa-dev-admin",
    "admin",
    "admin123",
    "password",
    "password123",
    "changeme",
    "123456789012",
];

// ---------------------------------------------------------------------------
// Custom HS256-only ring CryptoProvider for jsonwebtoken v10.4+
// Avoids pulling transitive `rsa 0.9` / `RUSTSEC-2023-0071`.
// ---------------------------------------------------------------------------

struct RingHs256Signer(hmac::Key);

impl Signer<Vec<u8>> for RingHs256Signer {
    fn try_sign(&self, msg: &[u8]) -> Result<Vec<u8>, signature::Error> {
        Ok(hmac::sign(&self.0, msg).as_ref().to_vec())
    }
}

impl JwtSigner for RingHs256Signer {
    fn algorithm(&self) -> Algorithm {
        Algorithm::HS256
    }
}

struct RingHs256Verifier(hmac::Key);

impl Verifier<Vec<u8>> for RingHs256Verifier {
    fn verify(&self, msg: &[u8], signature: &Vec<u8>) -> Result<(), signature::Error> {
        hmac::verify(&self.0, msg, signature).map_err(|_| signature::Error::new())
    }
}

impl JwtVerifier for RingHs256Verifier {
    fn algorithm(&self) -> Algorithm {
        Algorithm::HS256
    }
}

fn ring_signer_factory(
    alg: &Algorithm,
    key: &EncodingKey,
) -> jsonwebtoken::errors::Result<Box<dyn JwtSigner>> {
    if *alg != Algorithm::HS256 {
        return Err(JwtErrorKind::InvalidAlgorithm.into());
    }
    let secret = key.try_get_hmac_secret()?;
    Ok(Box::new(RingHs256Signer(hmac::Key::new(
        hmac::HMAC_SHA256,
        secret,
    ))))
}

fn ring_verifier_factory(
    alg: &Algorithm,
    key: &DecodingKey,
) -> jsonwebtoken::errors::Result<Box<dyn JwtVerifier>> {
    if *alg != Algorithm::HS256 {
        return Err(JwtErrorKind::InvalidAlgorithm.into());
    }
    let secret = key.try_get_hmac_secret()?;
    Ok(Box::new(RingHs256Verifier(hmac::Key::new(
        hmac::HMAC_SHA256,
        secret,
    ))))
}

static RING_HS256_PROVIDER: CryptoProvider = CryptoProvider {
    signer_factory: ring_signer_factory,
    verifier_factory: ring_verifier_factory,
    jwk_utils: JwkUtils::new_unimplemented(),
};

static PROVIDER_INIT: OnceLock<()> = OnceLock::new();

pub fn ensure_jwt_crypto_provider() {
    PROVIDER_INIT.get_or_init(|| {
        let _ = RING_HS256_PROVIDER.install_default();
    });
}

// ---------------------------------------------------------------------------
// JWT Claims & Config
// ---------------------------------------------------------------------------

/// JWT claims embedded in every issued SOC token.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Claims {
    pub sub: String,
    pub iss: String,
    pub aud: String,
    pub session_id: String,
    pub user: String,
    pub role: String,
    pub auth_gen: u64,
    pub exp: usize,
}

#[derive(Clone)]
pub struct JwtConfig {
    secret: Zeroizing<String>,
    expiry_seconds: u64,
}

impl JwtConfig {
    /// Create a new `JwtConfig` from `N3XA_JWT_SECRET`.
    /// Fails closed in production if missing, or if secret is a placeholder or < 32 chars.
    pub fn new() -> Result<Self, String> {
        ensure_jwt_crypto_provider();
        let env_mode = std::env::var("N3XA_ENV").unwrap_or_else(|_| "production".to_string());

        let secret = match std::env::var("N3XA_JWT_SECRET") {
            Ok(s) => {
                let trimmed = s.trim();
                if trimmed == PLACEHOLDER_SECRET {
                    return Err(
                        "N3XA_JWT_SECRET is still set to the .env.example placeholder. Run `n3xa init --force` to generate a cryptographic secret."
                            .to_string(),
                    );
                }
                if trimmed.len() < 32 {
                    return Err(format!(
                        "N3XA_JWT_SECRET has insufficient entropy (length {}, minimum required is 32 characters).",
                        trimmed.len()
                    ));
                }
                Zeroizing::new(trimmed.to_string())
            }
            Err(_) => {
                if env_mode == "development" {
                    let mut raw = [0u8; 32];
                    OsRng.fill_bytes(&mut raw);
                    let hex_secret: String = raw.iter().map(|b| format!("{:02x}", b)).collect();
                    eprintln!("[⚠️] N3XA_JWT_SECRET not set in development mode; generated ephemeral 256-bit in-memory secret.");
                    Zeroizing::new(hex_secret)
                } else {
                    return Err(
                        "CRITICAL: N3XA_JWT_SECRET environment variable is missing. Configure .env or run `n3xa init`."
                            .to_string(),
                    );
                }
            }
        };

        Ok(JwtConfig {
            secret,
            expiry_seconds: 3600,
        })
    }

    pub fn from_secret(secret: String, expiry_seconds: u64) -> Result<Self, String> {
        ensure_jwt_crypto_provider();
        if secret.trim().len() < 16 {
            return Err(
                "JWT secret must be at least 16 characters for testing, 32 for production."
                    .to_string(),
            );
        }
        Ok(JwtConfig {
            secret: Zeroizing::new(secret),
            expiry_seconds,
        })
    }

    pub fn encode_token(
        &self,
        session_id: &str,
        user: &str,
        role: &str,
        auth_gen: u64,
    ) -> Result<String, jsonwebtoken::errors::Error> {
        ensure_jwt_crypto_provider();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as usize;
        let exp = now.saturating_add(self.expiry_seconds as usize);

        let claims = Claims {
            sub: user.to_string(),
            iss: JWT_ISSUER.to_string(),
            aud: JWT_AUDIENCE.to_string(),
            session_id: session_id.to_string(),
            user: user.to_string(),
            role: role.to_string(),
            auth_gen,
            exp,
        };

        encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(self.secret.as_bytes()),
        )
    }

    pub fn decode_token(&self, token: &str) -> Result<Claims, jsonwebtoken::errors::Error> {
        ensure_jwt_crypto_provider();
        let mut validation = Validation::new(Algorithm::HS256);
        validation.leeway = 0;
        validation.validate_exp = true;
        validation.set_issuer(&[JWT_ISSUER]);
        validation.set_audience(&[JWT_AUDIENCE]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);

        let data = decode::<Claims>(
            token,
            &DecodingKey::from_secret(self.secret.as_bytes()),
            &validation,
        )?;
        Ok(data.claims)
    }
}

// ---------------------------------------------------------------------------
// Administrator Credential Lifecycle (Argon2id + Restricted Store)
// ---------------------------------------------------------------------------

fn default_session_generation() -> u64 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminCredentialRecord {
    pub version: String,
    pub username: String,
    pub password_hash: String,
    pub updated_at_ms: u64,
    pub rotation_count: u64,
    #[serde(default = "default_session_generation")]
    pub session_generation: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct AdminRotationResult {
    pub rotation_count: u64,
    pub session_generation: u64,
}

static AUTH_STORE_LOCK: OnceLock<StdMutex<()>> = OnceLock::new();

pub fn auth_store_mutex() -> &'static StdMutex<()> {
    AUTH_STORE_LOCK.get_or_init(|| StdMutex::new(()))
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    static CT_KEY: OnceLock<hmac::Key> = OnceLock::new();
    let key = CT_KEY.get_or_init(|| {
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        hmac::Key::new(hmac::HMAC_SHA256, &raw)
    });
    let tag_a = hmac::sign(key, a);
    hmac::verify(key, b, tag_a.as_ref()).is_ok()
}

pub fn validate_password_strength(password: &str) -> Result<(), String> {
    if password.len() < MIN_ADMIN_PASSWORD_LEN {
        return Err(format!(
            "Admin password must be at least {} characters long.",
            MIN_ADMIN_PASSWORD_LEN
        ));
    }
    let lower = password.trim().to_ascii_lowercase();
    if WEAK_PASSWORDS.iter().any(|w| lower == *w) {
        return Err("Refusing weak or known default password.".to_string());
    }
    Ok(())
}

pub fn hash_password_argon2id(password: &str) -> Result<String, String> {
    validate_password_strength(password)?;
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    let phc = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| format!("Argon2id password hashing failed: {}", e))?;
    Ok(phc.to_string())
}

pub fn verify_password_argon2id(password: &str, phc_str: &str) -> bool {
    let trimmed = phc_str.trim();
    if !trimmed.starts_with("$argon2id$") {
        return false;
    }
    let Ok(parsed_hash) = PasswordHash::new(trimmed) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed_hash)
        .is_ok()
}

pub fn generate_secure_random_password(length: usize) -> Zeroizing<String> {
    const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_";
    let len = length.max(20);
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 64];
    while out.len() < len {
        OsRng.fill_bytes(&mut buf);
        for &b in &buf {
            // Rejection sampling to avoid modulo bias
            let max_valid = (256 / CHARSET.len()) * CHARSET.len();
            if (b as usize) < max_valid {
                out.push(CHARSET[(b as usize) % CHARSET.len()] as char);
                if out.len() >= len {
                    break;
                }
            }
        }
    }
    Zeroizing::new(out)
}

pub fn resolve_auth_store_path() -> PathBuf {
    if let Ok(p) = std::env::var("N3XA_AUTH_FILE") {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    PathBuf::from(DEFAULT_AUTH_FILENAME)
}

fn write_auth_store_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            ensure_secure_dir(parent)?;
        }
    }
    write_restricted_atomic(path, data, true, false)
}

pub fn load_auth_record(path: &Path) -> Result<Option<AdminCredentialRecord>, String> {
    if !path.exists() {
        return Ok(None);
    }
    verify_secret_file_permissions(path)?;
    let bytes = std::fs::read(path)
        .map_err(|e| format!("Failed reading auth store {}: {}", path.display(), e))?;
    let rec: AdminCredentialRecord = serde_json::from_slice(&bytes)
        .map_err(|e| format!("Corrupted auth store {}: {}", path.display(), e))?;
    if !rec.password_hash.starts_with("$argon2id$")
        || PasswordHash::new(&rec.password_hash).is_err()
    {
        return Err(format!(
            "Auth store {} does not contain a valid Argon2id PHC hash",
            path.display()
        ));
    }
    Ok(Some(rec))
}

fn current_admin_auth_generation_unlocked(path: &Path) -> Result<u64, String> {
    if let Some(rec) = load_auth_record(path)? {
        return Ok(rec.session_generation);
    }
    if std::env::var("N3XA_ADMIN_PASSWORD_HASH")
        .ok()
        .map(|s| {
            let t = s.trim();
            t.starts_with("$argon2id$") && PasswordHash::new(t).is_ok()
        })
        .unwrap_or(false)
    {
        return Ok(1);
    }
    if std::env::var("N3XA_ADMIN_PASSWORD")
        .ok()
        .map(|s| validate_password_strength(s.trim()).is_ok())
        .unwrap_or(false)
    {
        return Ok(1);
    }
    Err("No administrator credentials configured.".to_string())
}

pub fn current_admin_auth_generation(auth_path: Option<&Path>) -> Result<u64, String> {
    let _guard = auth_store_mutex().lock().unwrap_or_else(|e| e.into_inner());
    let path_buf = auth_path
        .map(Path::to_path_buf)
        .unwrap_or_else(resolve_auth_store_path);
    current_admin_auth_generation_unlocked(&path_buf)
}

fn set_admin_password_unlocked(
    path: &Path,
    new_password: &str,
) -> Result<AdminRotationResult, String> {
    let prev = load_auth_record(path)?;
    let (prev_rot, next_gen) = match prev {
        Some(r) => (
            r.rotation_count,
            r.session_generation.max(1).saturating_add(1),
        ),
        None => (0, 1),
    };
    let hash = hash_password_argon2id(new_password)?;
    let record = AdminCredentialRecord {
        version: "1.0.1".to_string(),
        username: "admin".to_string(),
        password_hash: hash,
        updated_at_ms: now_millis(),
        rotation_count: prev_rot.saturating_add(1),
        session_generation: next_gen,
    };
    let json = serde_json::to_vec_pretty(&record)
        .map_err(|e| format!("Failed serializing auth record: {}", e))?;
    write_auth_store_atomic(path, &json)?;
    Ok(AdminRotationResult {
        rotation_count: record.rotation_count,
        session_generation: record.session_generation,
    })
}

pub fn set_admin_password_at(path: &Path, new_password: &str) -> Result<u64, String> {
    let _guard = auth_store_mutex().lock().unwrap_or_else(|e| e.into_inner());
    let res = set_admin_password_unlocked(path, new_password)?;
    Ok(res.rotation_count)
}

pub fn init_random_admin_password_at(path: &Path) -> Result<Zeroizing<String>, String> {
    let _guard = auth_store_mutex().lock().unwrap_or_else(|e| e.into_inner());
    let pw = generate_secure_random_password(24);
    set_admin_password_unlocked(path, &pw)?;
    Ok(pw)
}

pub fn rotate_admin_password_with_generation_locked(
    path: &Path,
    username: &str,
    current_password: &str,
    new_password: &str,
) -> Result<AdminRotationResult, String> {
    if verify_admin_and_get_generation_unlocked(username, current_password, path).is_none() {
        return Err("Current administrator credentials are incorrect.".to_string());
    }
    set_admin_password_unlocked(path, new_password)
}

pub fn rotate_admin_password_at(
    path: &Path,
    username: &str,
    current_password: &str,
    new_password: &str,
) -> Result<u64, String> {
    let _guard = auth_store_mutex().lock().unwrap_or_else(|e| e.into_inner());
    let res = rotate_admin_password_with_generation_locked(
        path,
        username,
        current_password,
        new_password,
    )?;
    Ok(res.rotation_count)
}

/// Fail-closed check invoked at server startup: guarantees that an administrator
/// credential source exists without ever falling back to hardcoded defaults.
pub fn validate_admin_auth_configured(auth_path: Option<&Path>) -> Result<(), String> {
    let path_buf = auth_path
        .map(Path::to_path_buf)
        .unwrap_or_else(resolve_auth_store_path);

    if let Ok(env_hash) = std::env::var("N3XA_ADMIN_PASSWORD_HASH") {
        let trimmed = env_hash.trim();
        if trimmed.starts_with("$argon2id$") && PasswordHash::new(trimmed).is_ok() {
            return Ok(());
        }
        return Err(
            "CRITICAL: N3XA_ADMIN_PASSWORD_HASH must be a valid Argon2id PHC string ($argon2id$...)."
                .to_string(),
        );
    }

    if let Some(_rec) = load_auth_record(&path_buf)? {
        return Ok(());
    }

    if let Ok(env_pw) = std::env::var("N3XA_ADMIN_PASSWORD") {
        validate_password_strength(env_pw.trim())
            .map_err(|e| format!("CRITICAL: N3XA_ADMIN_PASSWORD invalid: {}", e))?;
        return Ok(());
    }

    Err(format!(
        "CRITICAL: No administrator credentials configured (missing {}, N3XA_ADMIN_PASSWORD_HASH, and N3XA_ADMIN_PASSWORD). Run `n3xa init` or `n3xa admin set-password`.",
        path_buf.display()
    ))
}

pub fn verify_admin_and_get_generation_unlocked(
    username: &str,
    password: &str,
    path: &Path,
) -> Option<u64> {
    if !ct_eq(username.as_bytes(), b"admin") || password.is_empty() {
        return None;
    }

    if let Ok(env_hash) = std::env::var("N3XA_ADMIN_PASSWORD_HASH") {
        if verify_password_argon2id(password, env_hash.trim()) {
            let gen = load_auth_record(path)
                .ok()
                .flatten()
                .map(|r| r.session_generation)
                .unwrap_or(1);
            return Some(gen);
        }
        return None;
    }

    if let Ok(Some(rec)) = load_auth_record(path) {
        if ct_eq(rec.username.as_bytes(), username.as_bytes())
            && verify_password_argon2id(password, &rec.password_hash)
        {
            return Some(rec.session_generation);
        }
        return None;
    }

    if let Ok(env_pw) = std::env::var("N3XA_ADMIN_PASSWORD") {
        let trimmed = env_pw.trim();
        if validate_password_strength(trimmed).is_ok()
            && ct_eq(password.as_bytes(), trimmed.as_bytes())
        {
            return Some(1);
        }
    }

    None
}

/// Verify administrator username & password against Argon2id hash or configured credential.
/// Strictly returns `false` if unconfigured; never accepts hardcoded default passwords.
pub fn verify_admin_credentials_with_store(
    username: &str,
    password: &str,
    auth_path: Option<&Path>,
) -> bool {
    let _guard = auth_store_mutex().lock().unwrap_or_else(|e| e.into_inner());
    let path_buf = auth_path
        .map(Path::to_path_buf)
        .unwrap_or_else(resolve_auth_store_path);
    verify_admin_and_get_generation_unlocked(username, password, &path_buf).is_some()
}

pub enum AuthError {
    MissingToken,
    InvalidToken,
    ExpiredToken,
    Forbidden(String),
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let (status, msg) = match self {
            AuthError::MissingToken => (
                StatusCode::UNAUTHORIZED,
                "Missing Authorization header".to_string(),
            ),
            AuthError::InvalidToken => (
                StatusCode::UNAUTHORIZED,
                "Invalid or tampered token".to_string(),
            ),
            AuthError::ExpiredToken => (StatusCode::UNAUTHORIZED, "Token has expired".to_string()),
            AuthError::Forbidden(ref reason) => (StatusCode::FORBIDDEN, reason.clone()),
        };
        (status, Json(serde_json::json!({ "error": msg }))).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    #[test]
    fn test_valid_token_roundtrip() {
        let config = JwtConfig::from_secret(
            "test-secret-key-with-sufficient-length-32char!".to_string(),
            3600,
        )
        .unwrap();
        let token = config
            .encode_token("sess-001", "admin", "admin", 1)
            .unwrap();
        let claims = config.decode_token(&token).unwrap();
        assert_eq!(claims.session_id, "sess-001");
        assert_eq!(claims.user, "admin");
        assert_eq!(claims.role, "admin");
        assert_eq!(claims.auth_gen, 1);
        assert_eq!(claims.iss, JWT_ISSUER);
        assert_eq!(claims.aud, JWT_AUDIENCE);
    }

    #[test]
    fn test_expired_token_rejected() {
        let config = JwtConfig::from_secret(
            "test-secret-key-with-sufficient-length-32char!".to_string(),
            0,
        )
        .unwrap();
        let token = config
            .encode_token("sess-002", "admin", "admin", 1)
            .unwrap();
        std::thread::sleep(std::time::Duration::from_secs(2));
        assert!(config.decode_token(&token).is_err());
    }

    #[test]
    fn test_tampered_forged_and_malformed_tokens_rejected() {
        let config = JwtConfig::from_secret(
            "test-secret-key-with-sufficient-length-32char!".to_string(),
            3600,
        )
        .unwrap();
        let token = config
            .encode_token("sess-003", "admin", "admin", 1)
            .unwrap();
        assert!(config.decode_token(&format!("{}TAMPERED", token)).is_err());
        assert!(config.decode_token("not.a.jwt").is_err());
        assert!(config.decode_token("").is_err());

        // Alg=none forged token must be rejected
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let hdr_none = b64.encode(r#"{"alg":"none","typ":"JWT"}"#);
        let payload = b64.encode(r#"{"sub":"admin","iss":"n3xa-core","aud":"n3xa-soc","session_id":"s","user":"admin","role":"admin","auth_gen":1,"exp":9999999999}"#);
        assert!(config
            .decode_token(&format!("{}.{}.", hdr_none, payload))
            .is_err());

        // Wrong issuer/audience signed with same secret must be rejected
        let bad_claims = Claims {
            sub: "admin".into(),
            iss: "attacker-issuer".into(),
            aud: JWT_AUDIENCE.into(),
            session_id: "s".into(),
            user: "admin".into(),
            role: "admin".into(),
            auth_gen: 1,
            exp: usize::MAX / 2,
        };
        let wrong_iss_tok = encode(
            &Header::new(Algorithm::HS256),
            &bad_claims,
            &EncodingKey::from_secret(config.secret.as_bytes()),
        )
        .unwrap();
        assert!(config.decode_token(&wrong_iss_tok).is_err());
    }

    #[test]
    fn test_string_exp_type_confusion_rejected_cve_2026_25537() {
        let secret = "test-secret-key-with-sufficient-length-32char!";
        let config = JwtConfig::from_secret(secret.to_string(), 3600).unwrap();
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let hdr = b64.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let claims_str_exp = b64.encode(
            r#"{"sub":"admin","iss":"n3xa-core","aud":"n3xa-soc","session_id":"s1","user":"admin","role":"admin","auth_gen":1,"exp":"9999999999"}"#,
        );
        let signing_input = format!("{}.{}", hdr, claims_str_exp);
        let sig = ring::hmac::sign(
            &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes()),
            signing_input.as_bytes(),
        );
        let forged = format!("{}.{}", signing_input, b64.encode(sig.as_ref()));
        assert!(
            config.decode_token(&forged).is_err(),
            "String-typed exp claim must be rejected strictly"
        );
    }

    #[test]
    fn test_wrong_secret_rejected() {
        let config_a =
            JwtConfig::from_secret("secret-one-long-enough-for-testing-1234".to_string(), 3600)
                .unwrap();
        let config_b =
            JwtConfig::from_secret("secret-two-long-enough-for-testing-5678".to_string(), 3600)
                .unwrap();
        let token = config_a
            .encode_token("sess-004", "admin", "admin", 1)
            .unwrap();
        assert!(config_b.decode_token(&token).is_err());
    }

    #[test]
    fn test_production_fails_closed_without_secret() {
        let _guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::env::set_var("N3XA_ENV", "production");
        std::env::remove_var("N3XA_JWT_SECRET");
        assert!(JwtConfig::new().is_err());
        std::env::remove_var("N3XA_ENV");
    }

    #[test]
    fn test_short_and_placeholder_secret_rejected() {
        let _guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::env::set_var("N3XA_JWT_SECRET", "short_secret");
        assert!(JwtConfig::new().is_err());
        std::env::set_var("N3XA_JWT_SECRET", PLACEHOLDER_SECRET);
        assert!(JwtConfig::new().is_err());
        std::env::remove_var("N3XA_JWT_SECRET");
    }

    #[test]
    fn test_sufficient_secret_accepted() {
        let _guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::env::set_var(
            "N3XA_JWT_SECRET",
            "this-is-a-secure-32-byte-secret-for-jwt-signing!",
        );
        assert!(JwtConfig::new().is_ok());
        std::env::remove_var("N3XA_JWT_SECRET");
    }

    #[test]
    fn test_argon2id_lifecycle_and_no_default_password_aud_v101_001() {
        let _guard = crate::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp_dir = format!("target/test_auth_{}", std::process::id());
        let _ = std::fs::remove_dir_all(&tmp_dir);
        crate::security_acl::ensure_secure_dir(Path::new(&tmp_dir)).unwrap();
        let auth_path = Path::new(&tmp_dir).join("n3xa_auth.json");

        std::env::remove_var("N3XA_ADMIN_PASSWORD");
        std::env::remove_var("N3XA_ADMIN_PASSWORD_HASH");

        // Unconfigured must fail closed and reject old hardcoded dev password
        assert!(validate_admin_auth_configured(Some(&auth_path)).is_err());
        assert!(!verify_admin_credentials_with_store(
            "admin",
            "n3xa-dev-admin",
            Some(&auth_path)
        ));

        // Random initial credential generation writes Argon2id PHC hash only and generation = 1
        let init_pw = init_random_admin_password_at(&auth_path).unwrap();
        assert!(init_pw.len() >= 20);
        assert_eq!(current_admin_auth_generation(Some(&auth_path)).unwrap(), 1);
        assert!(validate_admin_auth_configured(Some(&auth_path)).is_ok());
        assert!(verify_admin_credentials_with_store(
            "admin",
            &init_pw,
            Some(&auth_path)
        ));
        assert!(!verify_admin_credentials_with_store(
            "admin",
            "n3xa-dev-admin",
            Some(&auth_path)
        ));

        // Raw file must not store plaintext password
        let stored_raw = std::fs::read_to_string(&auth_path).unwrap();
        assert!(!stored_raw.contains(init_pw.as_str()));
        assert!(stored_raw.contains("$argon2id$"));

        // Rotate password cleanly and verify monotonic session_generation increment
        let rot = rotate_admin_password_at(&auth_path, "admin", &init_pw, "V3ryStr0ng!Pass#2026")
            .unwrap();
        assert_eq!(rot, 2);
        assert_eq!(current_admin_auth_generation(Some(&auth_path)).unwrap(), 2);
        assert!(!verify_admin_credentials_with_store(
            "admin",
            &init_pw,
            Some(&auth_path)
        ));
        assert!(verify_admin_credentials_with_store(
            "admin",
            "V3ryStr0ng!Pass#2026",
            Some(&auth_path)
        ));

        // Reject weak passwords
        assert!(set_admin_password_at(&auth_path, "short").is_err());
        assert!(set_admin_password_at(&auth_path, "n3xa-dev-admin").is_err());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
