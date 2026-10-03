//! JWT authentication for N3XA admin endpoints.
//!
//! - Uses HS256 (HMAC-SHA256) for token signing.
//! - Secret sourced from `N3XA_JWT_SECRET` env var; falls back to a fixed dev-mode
//!   secret if unset (documented in SECURITY_NOTES.md as insecure for production).
//! - Token lifetime: 1 hour (3600s), no refresh mechanism.
//! - Claims contain session_id, user, role, and exp (UNIX timestamp).

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::{Serialize, Deserialize};
use jsonwebtoken::{encode, decode, Header, Algorithm, Validation, EncodingKey, DecodingKey};
use std::time::{SystemTime, UNIX_EPOCH};

/// JWT claims embedded in every issued token.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Claims {
    pub session_id: String,
    pub user: String,
    pub role: String,
    pub exp: usize,
}

/// JWT configuration: signing secret and token lifetime.
#[derive(Clone)]
pub struct JwtConfig {
    secret: String,
    expiry_seconds: u64,
}

impl JwtConfig {
    /// Create a new JwtConfig.
    /// Reads `N3XA_JWT_SECRET` from the environment.
    /// Fails closed if missing in production mode, or if secret has insufficient entropy (< 32 characters).
    pub fn new() -> Result<Self, String> {
        let env_mode = std::env::var("N3XA_ENV").unwrap_or_else(|_| "development".to_string());

        let secret = match std::env::var("N3XA_JWT_SECRET") {
            Ok(s) => {
                if s.trim().len() < 32 {
                    return Err(format!(
                        "N3XA_JWT_SECRET has insufficient entropy (length {}, minimum required is 32 characters / 256 bits).",
                        s.trim().len()
                    ));
                }
                s
            }
            Err(_) => {
                if env_mode == "production" {
                    return Err("CRITICAL: N3XA_JWT_SECRET environment variable is missing. Production mode requires an explicit, secure JWT secret.".to_string());
                } else {
                    eprintln!("[⚠️] N3XA_JWT_SECRET not set in development mode. Generating ephemeral high-entropy in-memory secret.");
                    format!("{}_{}", uuid::Uuid::new_v4(), uuid::Uuid::new_v4())
                }
            }
        };

        Ok(JwtConfig {
            secret,
            expiry_seconds: 3600, // 1 hour
        })
    }

    /// Create JwtConfig directly from a provided secret string (used for tests and custom config).
    pub fn from_secret(secret: String, expiry_seconds: u64) -> Result<Self, String> {
        if secret.trim().len() < 16 {
            return Err("JWT secret must be at least 16 characters for testing, 32 for production.".to_string());
        }
        Ok(JwtConfig {
            secret,
            expiry_seconds,
        })
    }

    /// Issue an HS256-signed JWT containing the given session/user/role claims.
    pub fn encode_token(&self, session_id: &str, user: &str, role: &str) -> Result<String, jsonwebtoken::errors::Error> {
        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as usize
            + self.expiry_seconds as usize;

        let claims = Claims {
            session_id: session_id.to_string(),
            user: user.to_string(),
            role: role.to_string(),
            exp,
        };

        encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(self.secret.as_bytes()),
        )
    }

    /// Decode and validate a JWT (checks HS256 signature + expiry).
    pub fn decode_token(&self, token: &str) -> Result<Claims, jsonwebtoken::errors::Error> {
        let mut validation = Validation::new(Algorithm::HS256);
        validation.leeway = 0; // Strict expiry enforcement
        let data = decode::<Claims>(
            token,
            &DecodingKey::from_secret(self.secret.as_bytes()),
            &validation,
        )?;
        Ok(data.claims)
    }
}

/// Authentication error types, each mapped to an HTTP 401 response.
pub enum AuthError {
    MissingToken,
    InvalidToken,
    ExpiredToken,
    Forbidden(String),
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let (status, msg) = match self {
            AuthError::MissingToken => (StatusCode::UNAUTHORIZED, "Missing Authorization header".to_string()),
            AuthError::InvalidToken => (StatusCode::UNAUTHORIZED, "Invalid or tampered token".to_string()),
            AuthError::ExpiredToken => (StatusCode::UNAUTHORIZED, "Token has expired".to_string()),
            AuthError::Forbidden(ref reason) => (StatusCode::FORBIDDEN, reason.clone()),
        };
        (status, Json(serde_json::json!({ "error": msg }))).into_response()
    }
}

// ---------------------------------------------------------------------------
// Tests — JWT encode/decode/tamper/expiry/entropy
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_token_roundtrip() {
        let config = JwtConfig::from_secret("test-secret-key-with-sufficient-length-32char!".to_string(), 3600).unwrap();
        let token = config.encode_token("sess-001", "admin", "admin").unwrap();
        let claims = config.decode_token(&token).unwrap();
        assert_eq!(claims.session_id, "sess-001");
        assert_eq!(claims.user, "admin");
        assert_eq!(claims.role, "admin");
    }

    #[test]
    fn test_expired_token_rejected() {
        let config = JwtConfig::from_secret("test-secret-key-with-sufficient-length-32char!".to_string(), 0).unwrap();
        let token = config.encode_token("sess-002", "admin", "admin").unwrap();
        std::thread::sleep(std::time::Duration::from_secs(2));
        let result = config.decode_token(&token);
        assert!(result.is_err(), "Expired token should be rejected");
    }

    #[test]
    fn test_tampered_token_rejected() {
        let config = JwtConfig::from_secret("test-secret-key-with-sufficient-length-32char!".to_string(), 3600).unwrap();
        let token = config.encode_token("sess-003", "admin", "admin").unwrap();
        let tampered = format!("{}TAMPERED", token);
        assert!(config.decode_token(&tampered).is_err(), "Tampered token should be rejected");
    }

    #[test]
    fn test_wrong_secret_rejected() {
        let config_a = JwtConfig::from_secret("secret-one-long-enough-for-testing-1234".to_string(), 3600).unwrap();
        let config_b = JwtConfig::from_secret("secret-two-long-enough-for-testing-5678".to_string(), 3600).unwrap();
        let token = config_a.encode_token("sess-004", "admin", "admin").unwrap();
        assert!(config_b.decode_token(&token).is_err(), "Token signed with different secret should be rejected");
    }

    static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn test_production_fails_closed_without_secret() {
        let _guard = TEST_ENV_LOCK.lock().unwrap();
        std::env::set_var("N3XA_ENV", "production");
        std::env::remove_var("N3XA_JWT_SECRET");
        let result = JwtConfig::new();
        assert!(result.is_err(), "Production mode must fail closed if N3XA_JWT_SECRET is missing");
        std::env::remove_var("N3XA_ENV");
    }

    #[test]
    fn test_short_secret_rejected() {
        let _guard = TEST_ENV_LOCK.lock().unwrap();
        std::env::set_var("N3XA_JWT_SECRET", "short_secret");
        let result = JwtConfig::new();
        assert!(result.is_err(), "Secret with < 32 characters must be rejected for insufficient entropy");
        std::env::remove_var("N3XA_JWT_SECRET");
    }

    #[test]
    fn test_sufficient_secret_accepted() {
        let _guard = TEST_ENV_LOCK.lock().unwrap();
        std::env::set_var("N3XA_JWT_SECRET", "this-is-a-secure-32-byte-secret-for-jwt-signing!");
        let result = JwtConfig::new();
        assert!(result.is_ok(), "High-entropy secret must be accepted");
        std::env::remove_var("N3XA_JWT_SECRET");
    }
}
