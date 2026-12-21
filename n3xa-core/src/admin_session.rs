//! Privileged-session identity scoring for N3XA.
//!
//! Tracks admin login sessions and in-session actions, then maps them to the
//! same 5-feature vector the existing Isolation Forest model expects. This lets
//! anomalous admin behavior (volume-based or type-based) score through the same
//! ML pipeline as network traffic — no new model, no retraining.
//!
//! Feature-vector mapping (admin session → network flow feature space):
//!   Flow Duration         → session elapsed time (seconds)
//!   Total Fwd Packets     → effective action count (boosted for suspicious types)
//!   Total Backward Packets → mirrors fwd (each action gets a system response)
//!   Flow Bytes/s          → effective action bytes / elapsed time
//!   Flow Packets/s        → effective action count / elapsed time
//!
//! Suspicious action types (disable_logging, delete_alert, modify_firewall, etc.)
//! receive a multiplier on the packet/byte features so the IF model sees them as
//! statistical outliers even at low volume. This is a feature-engineering trick,
//! not a new model.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// A single recorded admin action within a session.
#[derive(Debug, Clone)]
pub struct AdminAction {
    pub action_type: String,
    pub description: String,
    pub bytes: u32,
    pub timestamp: f64,
}

/// Action types considered inherently suspicious — a single occurrence should
/// be enough to push the feature vector into the IF model's anomaly region.
const SUSPICIOUS_ACTIONS: &[&str] = &[
    "disable_logging",
    "delete_alert",
    "modify_firewall",
    "export_data",
    "clear_ledger",
    "change_mode",
    "bulk_unblock",
];

/// Multiplier applied to suspicious actions in the feature vector.
/// A single suspicious action adds this many "effective packets/bytes" so the
/// IF model sees a statistical outlier even when overall volume is low.
const SUSPICIOUS_MULTIPLIER: f64 = 100.0;

/// Default session inactivity timeout in seconds (1 hour).
pub const DEFAULT_SESSION_TTL_SECS: f64 = 3600.0;

/// Default maximum session absolute lifetime in seconds (12 hours).
pub const DEFAULT_MAX_LIFETIME_SECS: f64 = 43200.0;

/// Default maximum number of concurrent active admin sessions.
pub const DEFAULT_MAX_SESSIONS: usize = 100;

/// Maximum number of actions retained in memory per session.
pub const MAX_ACTIONS_PER_SESSION: usize = 500;

fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

/// A tracked admin/privileged session.
#[derive(Debug, Clone)]
pub struct AdminSession {
    pub session_id: String,
    pub user: String,
    pub role: String,
    pub auth_generation: u64,
    pub start_time: f64,
    pub last_activity: f64,
    pub actions: Vec<AdminAction>,
}

impl AdminSession {
    pub fn new(session_id: String, user: String, role: String) -> Self {
        Self::new_with_generation(session_id, user, role, 1)
    }

    pub fn new_with_generation(
        session_id: String,
        user: String,
        role: String,
        auth_generation: u64,
    ) -> Self {
        let now = now_secs();
        AdminSession {
            session_id,
            user,
            role,
            auth_generation,
            start_time: now,
            last_activity: now,
            actions: Vec::new(),
        }
    }

    pub fn record_action(&mut self, action_type: String, description: String, bytes: u32) {
        let now = now_secs();
        self.last_activity = now;
        if self.actions.len() >= MAX_ACTIONS_PER_SESSION {
            self.actions.remove(0);
        }
        self.actions.push(AdminAction {
            action_type,
            description,
            bytes,
            timestamp: now,
        });
    }

    /// Map admin session state to the 5 features the Isolation Forest expects.
    pub fn get_features(&self) -> HashMap<String, f64> {
        let mut duration = now_secs() - self.start_time;
        if duration < 1.0 {
            duration = 1.0;
        }

        let action_count = self.actions.len() as f64;
        let total_bytes: f64 = self.actions.iter().map(|a| a.bytes as f64).sum();

        // Count suspicious actions and apply multiplier
        let suspicious_count: f64 = self
            .actions
            .iter()
            .filter(|a| SUSPICIOUS_ACTIONS.contains(&a.action_type.as_str()))
            .count() as f64;

        let effective_actions = action_count + suspicious_count * SUSPICIOUS_MULTIPLIER;
        let effective_bytes = total_bytes + suspicious_count * SUSPICIOUS_MULTIPLIER * 1000.0;

        let mut features = HashMap::new();
        features.insert("Flow Duration".to_string(), duration);
        features.insert("Total Fwd Packets".to_string(), effective_actions);
        features.insert("Total Backward Packets".to_string(), effective_actions);
        features.insert("Flow Bytes/s".to_string(), effective_bytes / duration);
        features.insert("Flow Packets/s".to_string(), effective_actions / duration);
        features
    }
}

/// Manages all active admin sessions with lifecycle and bounded storage constraints.
pub struct AdminSessionManager {
    pub sessions: HashMap<String, AdminSession>,
    pub ttl_secs: f64,
    pub max_lifetime_secs: f64,
    pub max_sessions: usize,
}

impl AdminSessionManager {
    pub fn new() -> Self {
        let ttl_secs = std::env::var("N3XA_SESSION_TTL_SECS")
            .ok()
            .and_then(|v| v.parse::<f64>().ok())
            .unwrap_or(DEFAULT_SESSION_TTL_SECS);

        let max_sessions = std::env::var("N3XA_MAX_SESSIONS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(DEFAULT_MAX_SESSIONS);

        AdminSessionManager {
            sessions: HashMap::new(),
            ttl_secs,
            max_lifetime_secs: DEFAULT_MAX_LIFETIME_SECS,
            max_sessions,
        }
    }

    pub fn with_limits(ttl_secs: f64, max_lifetime_secs: f64, max_sessions: usize) -> Self {
        AdminSessionManager {
            sessions: HashMap::new(),
            ttl_secs,
            max_lifetime_secs,
            max_sessions,
        }
    }

    /// Check if a session has expired based on inactivity TTL or max lifetime.
    pub fn is_expired(&self, session: &AdminSession, now: f64) -> bool {
        (now - session.last_activity > self.ttl_secs)
            || (now - session.start_time > self.max_lifetime_secs)
    }

    /// Prune expired sessions from memory.
    pub fn prune_expired(&mut self) -> usize {
        let now = now_secs();
        let ttl = self.ttl_secs;
        let max_life = self.max_lifetime_secs;
        let initial_len = self.sessions.len();

        self.sessions.retain(|_, s| {
            let inactive_for = now - s.last_activity;
            let total_life = now - s.start_time;
            inactive_for <= ttl && total_life <= max_life
        });

        initial_len - self.sessions.len()
    }

    pub fn start_session(&mut self, session_id: String, user: String, role: String) {
        self.start_session_with_generation(session_id, user, role, 1);
    }

    pub fn start_session_with_generation(
        &mut self,
        session_id: String,
        user: String,
        role: String,
        auth_generation: u64,
    ) {
        // Step 1: Clean up any expired sessions first
        self.prune_expired();

        // Step 2: Enforce bounded capacity — if still at limit, evict the least recently active session
        if self.sessions.len() >= self.max_sessions {
            if let Some(oldest_key) = self
                .sessions
                .iter()
                .min_by(|a, b| a.1.last_activity.total_cmp(&b.1.last_activity))
                .map(|(k, _)| k.clone())
            {
                self.sessions.remove(&oldest_key);
            }
        }

        let session =
            AdminSession::new_with_generation(session_id.clone(), user, role, auth_generation);
        self.sessions.insert(session_id, session);
    }

    /// Immediately terminate all active administrative sessions (e.g., on password rotation).
    pub fn invalidate_all_sessions(&mut self) -> usize {
        let count = self.sessions.len();
        self.sessions.clear();
        count
    }

    /// Terminate any sessions issued under an outdated credential generation.
    pub fn invalidate_stale_generations(&mut self, active_generation: u64) -> usize {
        let before = self.sessions.len();
        self.sessions
            .retain(|_, sess| sess.auth_generation == active_generation);
        before - self.sessions.len()
    }

    pub fn record_action(
        &mut self,
        session_id: &str,
        action_type: String,
        description: String,
        bytes: u32,
    ) -> bool {
        let ttl = self.ttl_secs;
        let max_life = self.max_lifetime_secs;
        if let Some(session) = self.sessions.get_mut(session_id) {
            let now = now_secs();
            if (now - session.last_activity > ttl) || (now - session.start_time > max_life) {
                return false;
            }
            session.record_action(action_type, description, bytes);
            true
        } else {
            false
        }
    }

    pub fn end_session(&mut self, session_id: &str) -> Option<AdminSession> {
        self.sessions.remove(session_id)
    }

    pub fn get_active_sessions(&self) -> Vec<&AdminSession> {
        let now = now_secs();
        self.sessions
            .values()
            .filter(|s| !self.is_expired(s, now))
            .collect()
    }
}

impl Default for AdminSessionManager {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Tests — feature mapping, suspicious action boost, session lifecycle & limits
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normal_session_low_features() {
        let mut session = AdminSession::new("s1".into(), "admin".into(), "admin".into());
        session.record_action("view_logs".into(), "Viewed logs".into(), 100);
        session.record_action("view_alerts".into(), "Viewed alerts".into(), 200);
        session.record_action("check_status".into(), "Status check".into(), 50);

        let feats = session.get_features();
        let fwd = feats["Total Fwd Packets"];
        let pps = feats["Flow Packets/s"];

        assert_eq!(fwd, 3.0);
        assert!(pps < 50.0, "Normal session pps={} should be low", pps);
    }

    #[test]
    fn test_suspicious_action_boosts_features() {
        let mut session = AdminSession::new("s2".into(), "admin".into(), "admin".into());
        session.record_action("disable_logging".into(), "Disabled audit logs".into(), 10);

        let feats = session.get_features();
        let fwd = feats["Total Fwd Packets"];

        assert_eq!(fwd, 101.0);
    }

    #[test]
    fn test_volume_anomaly_high_rate() {
        let mut session = AdminSession::new("s3".into(), "admin".into(), "admin".into());
        for _ in 0..200 {
            session.record_action("api_call".into(), "Rapid call".into(), 50);
        }

        let feats = session.get_features();
        let pps = feats["Flow Packets/s"];

        assert!(pps > 50.0, "Volume anomaly should produce high pps={}", pps);
    }

    #[test]
    fn test_session_manager_lifecycle() {
        let mut mgr = AdminSessionManager::new();
        mgr.start_session("s1".into(), "admin".into(), "admin".into());
        assert_eq!(mgr.get_active_sessions().len(), 1);

        assert!(mgr.record_action("s1", "view".into(), "Test".into(), 10));
        assert!(!mgr.record_action("nonexistent", "view".into(), "Test".into(), 10));

        let ended = mgr.end_session("s1");
        assert!(ended.is_some());
        assert_eq!(ended.unwrap().actions.len(), 1);
        assert_eq!(mgr.get_active_sessions().len(), 0);
    }

    #[test]
    fn test_session_expiration_cleanup_sec10() {
        // Create manager with a short 2-second TTL
        let mut mgr = AdminSessionManager::with_limits(2.0, 10.0, 50);
        mgr.start_session("sess_old".into(), "admin".into(), "admin".into());
        mgr.start_session("sess_active".into(), "admin".into(), "admin".into());

        // Backdate the first session's last activity by 5 seconds
        if let Some(s) = mgr.sessions.get_mut("sess_old") {
            s.last_activity -= 5.0;
        }

        // Active session list should now only contain sess_active
        let active = mgr.get_active_sessions();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].session_id, "sess_active");

        // Pruning should remove sess_old
        let pruned = mgr.prune_expired();
        assert_eq!(pruned, 1);
        assert_eq!(mgr.sessions.len(), 1);
        assert!(mgr.sessions.contains_key("sess_active"));
    }

    #[test]
    fn test_session_capacity_bounding_sec10() {
        // Manager with max 3 sessions
        let mut mgr = AdminSessionManager::with_limits(3600.0, 43200.0, 3);
        mgr.start_session("s1".into(), "u1".into(), "admin".into());
        // Stagger activity times
        if let Some(s) = mgr.sessions.get_mut("s1") {
            s.last_activity -= 10.0;
        }
        mgr.start_session("s2".into(), "u2".into(), "admin".into());
        if let Some(s) = mgr.sessions.get_mut("s2") {
            s.last_activity -= 5.0;
        }
        mgr.start_session("s3".into(), "u3".into(), "admin".into());
        assert_eq!(mgr.sessions.len(), 3);

        // Starting a 4th session must evict the oldest (s1)
        mgr.start_session("s4".into(), "u4".into(), "admin".into());
        assert_eq!(mgr.sessions.len(), 3);
        assert!(
            !mgr.sessions.contains_key("s1"),
            "Oldest session s1 must be evicted"
        );
        assert!(mgr.sessions.contains_key("s4"));
    }

    #[test]
    fn test_action_bounding_per_session() {
        let mut session = AdminSession::new("s_actions".into(), "admin".into(), "admin".into());
        for i in 0..(MAX_ACTIONS_PER_SESSION + 50) {
            session.record_action("action".into(), format!("Action {}", i), 10);
        }
        assert_eq!(
            session.actions.len(),
            MAX_ACTIONS_PER_SESSION,
            "Session actions must be capped at MAX_ACTIONS_PER_SESSION"
        );
    }

    #[test]
    fn test_session_eviction_handles_nan_timestamp_without_panic() {
        let mut mgr = AdminSessionManager::with_limits(3600.0, 43200.0, 2);
        mgr.start_session("s1".into(), "u1".into(), "admin".into());
        mgr.start_session("s2".into(), "u2".into(), "admin".into());
        if let Some(s) = mgr.sessions.get_mut("s1") {
            s.last_activity = f64::NAN;
        }
        // Must not panic even when comparing an anomalous NaN timestamp
        mgr.start_session("s3".into(), "u3".into(), "admin".into());
        assert_eq!(mgr.sessions.len(), 2);
    }
}
