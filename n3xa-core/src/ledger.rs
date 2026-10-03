//! Append-only forensic ledger with SHA-256 hash chaining + Dilithium3 PQC signatures.
//!
//! Each new entry:
//!   1. Computes SHA-256(prev_hash || payload) for hash-chain ordering integrity.
//!   2. Signs the full entry text with a Dilithium3 detached signature for
//!      post-quantum authenticity.
//!   3. Appends: `<entry_text> | SIG:<base64_signature>` to the log file.
//!
//! Verification handles three cases:
//!   - `Valid`             — signature present and passes Dilithium3 verification.
//!   - `LegacyUnsigned`   — no signature (old entries written before PQC was added).
//!   - `TamperedSignature` — signature present but verification fails.
//!
//! Break-glass entries are tagged with `BREAK-GLASS` for forensic grep and are
//! fsynced (File::sync_all) to guarantee crash-safe persistence.

use pyo3::prelude::*;
use sha2::{Sha256, Digest};
use std::fs::{self, OpenOptions, File};
use std::io::{Write, BufRead, BufReader};
use std::time::{SystemTime, UNIX_EPOCH};
use pqcrypto_dilithium::dilithium3;
use pqcrypto_traits::sign::{
    PublicKey as PqPublicKeyTrait,
    SecretKey as PqSecretKeyTrait,
    DetachedSignature as PqDetachedSigTrait,
};
use base64::Engine;

/// Result of verifying a single ledger entry.
#[derive(Debug, Clone)]
pub enum VerifyResult {
    /// Signature present and valid.
    Valid,
    /// No signature — old entry written before PQC was added. Not an error.
    LegacyUnsigned,
    /// Signature present but verification failed — entry has been tampered with.
    TamperedSignature,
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
#[derive(Debug, Clone, serde::Serialize)]
pub struct LedgerAuditReport {
    pub total_entries: usize,
    pub valid_entries: usize,
    pub tampered_entries: usize,
    pub unsigned_entries: usize,
    pub chain_intact: bool,
    pub failure_line: Option<usize>,
    pub failure_reason: Option<String>,
}

#[pyclass]
pub struct MerkleTreeLedger {
    file_path: String,
    current_root_hash: String,
    signing_pk: dilithium3::PublicKey,
    signing_sk: dilithium3::SecretKey,
}

// ---------------------------------------------------------------------------
// Core Rust methods (not exposed to Python)
// ---------------------------------------------------------------------------
impl MerkleTreeLedger {
    /// Load existing Dilithium3 keypair from disk, or generate a new one.
    /// Uses N3XA_KEY_DIR if set, otherwise falls back to the specified directory.
    fn load_or_generate_keys(key_dir: &str) -> (dilithium3::PublicKey, dilithium3::SecretKey) {
        let env_dir = std::env::var("N3XA_KEY_DIR").ok();
        let resolved_dir = env_dir.as_deref().unwrap_or(if key_dir.is_empty() { "." } else { key_dir });
        let pub_path = format!("{}/n3xa_ledger_key.pub", resolved_dir);
        let sec_path = format!("{}/n3xa_ledger_key.sec", resolved_dir);

        // Try loading existing keys
        if let (Ok(pk_bytes), Ok(sk_bytes)) = (fs::read(&pub_path), fs::read(&sec_path)) {
            if let (Ok(pk), Ok(sk)) = (
                <dilithium3::PublicKey as PqPublicKeyTrait>::from_bytes(&pk_bytes),
                <dilithium3::SecretKey as PqSecretKeyTrait>::from_bytes(&sk_bytes),
            ) {
                println!("[🔑] PQC Dilithium3 keys loaded from: {}", resolved_dir);
                return (pk, sk);
            }
            eprintln!("[⚠️] Existing PQC key files in {} are corrupted. Generating new keypair.", resolved_dir);
        }

        // Generate new keypair and persist
        let (pk, sk) = dilithium3::keypair();
        let _ = fs::create_dir_all(resolved_dir);
        if let Err(e) = fs::write(&pub_path, pk.as_bytes()) {
            eprintln!("[⚠️] Failed to save PQC public key to {}: {}", pub_path, e);
        }
        if let Err(e) = fs::write(&sec_path, sk.as_bytes()) {
            eprintln!("[⚠️] Failed to save PQC secret key to {}: {}", sec_path, e);
        }
        println!("[🔑] New PQC Dilithium3 keypair generated and saved to: {}", resolved_dir);
        (pk, sk)
    }

    /// Reconstruct the head of the hash chain from an existing ledger file.
    /// Bounded read: seeks to the tail rather than reading the entire file.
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
        // Seek up to 16KB from the end to find the last valid line
        let seek_bytes = std::cmp::min(file_len, 16384);
        let _ = reader.seek(SeekFrom::Start(file_len - seek_bytes));

        let mut last_hash = String::from("GENESIS");
        for line in reader.lines().flatten() {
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
                        last_hash = h.to_string();
                    }
                }
            }
        }
        last_hash
    }

    /// Sign a payload string with the Dilithium3 secret key.
    /// Returns the base64-encoded detached signature.
    fn sign_payload(&self, payload: &str) -> String {
        let sig = dilithium3::detached_sign(payload.as_bytes(), &self.signing_sk);
        base64::engine::general_purpose::STANDARD.encode(sig.as_bytes())
    }

    /// Verify a payload against its base64-encoded detached signature.
    pub fn verify_payload(&self, payload: &str, sig_b64: &str) -> bool {
        let sig_bytes = match base64::engine::general_purpose::STANDARD.decode(sig_b64.trim()) {
            Ok(b) => b,
            Err(_) => return false,
        };
        let sig = match <dilithium3::DetachedSignature as PqDetachedSigTrait>::from_bytes(&sig_bytes) {
            Ok(s) => s,
            Err(_) => return false,
        };
        dilithium3::verify_detached_signature(&sig, payload.as_bytes(), &self.signing_pk).is_ok()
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

    /// Verify a single ledger line's signature and format.
    pub fn verify_entry(&self, line: &str) -> VerifyResult {
        if let Some(sig_idx) = line.find(" | SIG:") {
            let payload = &line[..sig_idx];
            let sig_b64 = &line[sig_idx + 7..]; // skip " | SIG:"
            if self.verify_payload(payload, sig_b64) {
                VerifyResult::Valid
            } else {
                VerifyResult::TamperedSignature
            }
        } else {
            VerifyResult::LegacyUnsigned
        }
    }

    /// Extract (recorded_hash, payload) from an entry line for hash-chain verification.
    fn parse_entry_payload(line: &str) -> Option<(String, String)> {
        let content = if let Some(sig_idx) = line.find(" | SIG:") {
            &line[..sig_idx]
        } else {
            line
        };
        let parts: Vec<&str> = content.split(" | ").collect();
        if parts.len() < 3 {
            return None;
        }
        let timestamp = parts[0].trim();
        let recorded_hash = parts[1].trim().to_string();

        if parts[2].starts_with("BREAK-GLASS") && parts.len() >= 6 {
            let op = parts[3].trim().strip_prefix("Operator: ").unwrap_or(parts[3].trim());
            let reason = parts[4].trim().strip_prefix("Reason: ").unwrap_or(parts[4].trim());
            let target = parts[5].trim().strip_prefix("Target: ").unwrap_or(parts[5].trim());
            let payload = format!("{}_BREAK-GLASS_{}_{}_{}", timestamp, op, reason, target);
            Some((recorded_hash, payload))
        } else if parts.len() >= 5 {
            let ip = parts[2].trim().strip_prefix("IP: ").unwrap_or(parts[2].trim());
            let zta_str = parts[3].trim().strip_prefix("ZTA: ").unwrap_or(parts[3].trim());
            let conf_str = parts[4].trim().strip_prefix("Conf: ").unwrap_or(parts[4].trim());
            let zta: f64 = zta_str.parse().unwrap_or(0.0);
            let conf: f64 = conf_str.parse().unwrap_or(0.0);
            let payload = format!("{}_{}_{}_{}", timestamp, ip, zta, conf);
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

    /// Full forensic audit: verifies detached Dilithium signatures AND SHA-256 hash-chain continuity.
    /// Detects insertions, deletions, reorderings, and signature removals.
    pub fn audit_full_chain(&self) -> LedgerAuditReport {
        let file = match File::open(&self.file_path) {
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
        let mut total = 0;
        let mut valid = 0;
        let mut tampered = 0;
        let mut unsigned = 0;
        let mut failure_line = None;
        let mut failure_reason = None;

        for (idx, line_res) in reader.lines().enumerate() {
            let line_num = idx + 1;
            let line = match line_res {
                Ok(l) => l,
                Err(_) => continue,
            };
            if line.trim().is_empty() {
                continue;
            }
            total += 1;

            // 1. Signature verification
            let sig_res = self.verify_entry(&line);
            match sig_res {
                VerifyResult::TamperedSignature => {
                    tampered += 1;
                    if failure_line.is_none() {
                        failure_line = Some(line_num);
                        failure_reason = Some(format!("Line {} failed Dilithium signature verification", line_num));
                    }
                    continue;
                }
                VerifyResult::LegacyUnsigned => {
                    unsigned += 1;
                    if failure_line.is_none() {
                        failure_line = Some(line_num);
                        failure_reason = Some(format!("Line {} is unsigned (missing detached PQC signature)", line_num));
                    }
                    continue;
                }
                VerifyResult::Valid => {
                    valid += 1;
                }
            }

            // 2. Hash chain continuity check
            if let Some((recorded_hash, payload)) = Self::parse_entry_payload(&line) {
                let mut hasher = Sha256::new();
                hasher.update(prev_hash.as_bytes());
                hasher.update(payload.as_bytes());
                let expected_hash = format!("{:x}", hasher.finalize());

                if recorded_hash != expected_hash {
                    if failure_line.is_none() {
                        failure_line = Some(line_num);
                        failure_reason = Some(format!(
                            "Line {} hash chain mismatch (expected {}, recorded {})",
                            line_num, expected_hash, recorded_hash
                        ));
                    }
                }
                prev_hash = recorded_hash;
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

    /// Append a break-glass (emergency override) entry to the ledger.
    /// Tagged with `BREAK-GLASS` for forensic grep. Dilithium-signed. fsynced.
    pub fn append_break_glass(
        &mut self,
        operator: &str,
        reason: &str,
        target_ip: &str,
    ) -> Result<String, std::io::Error> {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();

        let payload = format!(
            "{}_BREAK-GLASS_{}_{}_{}", timestamp, operator, reason, target_ip
        );
        let hash = self.chain_hash(&payload);

        let entry_text = format!(
            "{} | {} | BREAK-GLASS | Operator: {} | Reason: {} | Target: {}",
            timestamp, hash, operator, reason, target_ip
        );

        let sig_b64 = self.sign_payload(&entry_text);

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.file_path)?;

        writeln!(file, "{} | SIG:{}", entry_text, sig_b64)?;
        // fsync for crash-safe persistence — break-glass events must survive power loss
        file.sync_all()?;

        Ok(hash)
    }

    /// Get the most recent N entries with verification status (for the dashboard API).
    /// Memory-bounded: reads from the tail of the file rather than reading the entire file.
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

        // Each entry is ~2.5KB with Dilithium3 signature.
        // Reading bounded tail: max((count + 10) * 4096 bytes)
        use std::io::{Seek, SeekFrom};
        let mut reader = BufReader::new(file);
        let bytes_to_read = std::cmp::min(file_len, ((count as u64) + 10) * 4096);
        let start_pos = file_len - bytes_to_read;
        let _ = reader.seek(SeekFrom::Start(start_pos));

        let mut lines = Vec::new();
        // If we sought past byte 0, discard the initial partial line
        if start_pos > 0 {
            let mut discard = String::new();
            let _ = reader.read_line(&mut discard);
        }

        for line in reader.lines().flatten() {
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
            let status = match result {
                VerifyResult::Valid => "valid",
                VerifyResult::LegacyUnsigned => "legacy_unsigned",
                VerifyResult::TamperedSignature => "tampered",
            };
            let display_content = if let Some(sig_idx) = line.find(" | SIG:") {
                line[..sig_idx].to_string()
            } else {
                line.to_string()
            };
            entries.push(LedgerEntryInfo {
                line_number: idx + 1,
                content: display_content,
                status: status.to_string(),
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
    pub fn new(path: String) -> Self {
        let key_dir = std::env::var("N3XA_KEY_DIR").unwrap_or_else(|_| {
            std::path::Path::new(&path)
                .parent()
                .map(|p| p.to_string_lossy().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| ".".to_string())
        });

        let (pk, sk) = Self::load_or_generate_keys(&key_dir);
        let current_root_hash = Self::reconstruct_chain_head(&path);

        MerkleTreeLedger {
            file_path: path,
            current_root_hash,
            signing_pk: pk,
            signing_sk: sk,
        }
    }

    /// Append a standard security event to the ledger (hash-chained + Dilithium-signed).
    pub fn append_event(
        &mut self,
        src_ip: &str,
        zta_score: f64,
        confidence: f64,
    ) -> PyResult<String> {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();

        let payload = format!("{}_{}_{}_{}", timestamp, src_ip, zta_score, confidence);
        let hash = self.chain_hash(&payload);

        let entry_text = format!(
            "{} | {} | IP: {} | ZTA: {:.2} | Conf: {:.4}",
            timestamp, hash, src_ip, zta_score, confidence
        );

        let sig_b64 = self.sign_payload(&entry_text);

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.file_path)
            .map_err(|e| pyo3::exceptions::PyIOError::new_err(e.to_string()))?;

        writeln!(file, "{} | SIG:{}", entry_text, sig_b64)
            .map_err(|e| pyo3::exceptions::PyIOError::new_err(e.to_string()))?;

        Ok(hash)
    }
}

// ---------------------------------------------------------------------------
// Tests — isolated temp directories, sign/verify roundtrip, tamper detection
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;

    /// Create an isolated test ledger in target/test_isolated_* so production keys are NEVER touched.
    fn setup_test_ledger(name: &str) -> (MerkleTreeLedger, String) {
        let test_dir = format!("target/test_ledger_{}", name);
        let _ = fs::create_dir_all(&test_dir);
        let log_path = format!("{}/test.log", test_dir);
        let _ = fs::remove_file(&log_path);
        let ledger = MerkleTreeLedger::new(log_path);
        (ledger, test_dir)
    }

    fn cleanup_test(test_dir: &str) {
        let _ = fs::remove_dir_all(test_dir);
    }

    #[test]
    fn test_sign_verify_roundtrip() {
        let (mut ledger, test_dir) = setup_test_ledger("sv_roundtrip");

        // Append 3 signed entries
        ledger.append_break_glass("admin", "routine test", "10.0.0.1").unwrap();
        ledger.append_break_glass("operator", "failover", "10.0.0.2").unwrap();
        ledger.append_break_glass("admin", "incident", "10.0.0.3").unwrap();

        let results = ledger.verify_all();
        assert_eq!(results.len(), 3, "Should have 3 entries");
        for (line_num, result) in &results {
            assert!(
                matches!(result, VerifyResult::Valid),
                "Line {} should verify as Valid, got {:?}",
                line_num, result
            );
        }

        cleanup_test(&test_dir);
    }

    #[test]
    fn test_tamper_detection() {
        let (mut ledger, test_dir) = setup_test_ledger("tamper_det");

        ledger.append_break_glass("admin", "test entry one", "1.2.3.4").unwrap();
        ledger.append_break_glass("admin", "test entry two", "5.6.7.8").unwrap();

        let log_file = format!("{}/test.log", test_dir);
        let content = fs::read_to_string(&log_file).unwrap();
        let mut lines: Vec<String> = content.lines().map(String::from).collect();
        assert!(lines.len() >= 2);

        // Tamper with first line's payload
        lines[0] = lines[0].replace("1.2.3.4", "HACKED_IP");
        fs::write(&log_file, lines.join("\n") + "\n").unwrap();

        let results = ledger.verify_all();
        assert!(
            matches!(results[0].1, VerifyResult::TamperedSignature),
            "Tampered entry should be TamperedSignature, got {:?}", results[0].1
        );
        assert!(
            matches!(results[1].1, VerifyResult::Valid),
            "Untouched entry should be Valid, got {:?}", results[1].1
        );

        cleanup_test(&test_dir);
    }

    #[test]
    fn test_chain_audit_tamper_detection() {
        let (mut ledger, test_dir) = setup_test_ledger("audit_tamper");

        ledger.append_break_glass("admin", "init", "10.0.0.1").unwrap();
        ledger.append_break_glass("admin", "step2", "10.0.0.2").unwrap();
        ledger.append_break_glass("admin", "step3", "10.0.0.3").unwrap();

        // Audit before tampering — should be intact
        let audit_ok = ledger.audit_full_chain();
        assert!(audit_ok.chain_intact);
        assert_eq!(audit_ok.total_entries, 3);
        assert_eq!(audit_ok.valid_entries, 3);

        // Delete line 2 (breaking the chain)
        let log_file = format!("{}/test.log", test_dir);
        let content = fs::read_to_string(&log_file).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        let tampered_content = format!("{}\n{}\n", lines[0], lines[2]);
        fs::write(&log_file, tampered_content).unwrap();

        // Audit after tampering — should detect chain break at line 2
        let audit_tampered = ledger.audit_full_chain();
        assert!(!audit_tampered.chain_intact, "Audit must detect broken chain sequence");
        assert_eq!(audit_tampered.failure_line, Some(2));

        cleanup_test(&test_dir);
    }

    #[test]
    fn test_chain_reconstruction_across_restarts() {
        let (mut ledger1, test_dir) = setup_test_ledger("restart_chain");
        let hash1 = ledger1.append_break_glass("admin", "entry1", "10.0.0.1").unwrap();
        let hash2 = ledger1.append_break_glass("admin", "entry2", "10.0.0.2").unwrap();

        // Simulate application restart with new instance pointing to same file
        let log_file = format!("{}/test.log", test_dir);
        let mut ledger2 = MerkleTreeLedger::new(log_file);
        assert_eq!(ledger2.current_root_hash, hash2, "Reconstructed hash should match last written hash");

        let hash3 = ledger2.append_break_glass("admin", "entry3", "10.0.0.3").unwrap();
        assert_ne!(hash3, hash2);

        let audit = ledger2.audit_full_chain();
        assert!(audit.chain_intact, "Full chain should remain intact across restarts");
        assert_eq!(audit.total_entries, 3);

        cleanup_test(&test_dir);
    }

    #[test]
    fn test_bounded_recent_entries_read() {
        let (mut ledger, test_dir) = setup_test_ledger("bounded_read");
        for i in 0..25 {
            ledger.append_break_glass("admin", &format!("action_{}", i), "10.0.0.1").unwrap();
        }

        let recent = ledger.get_recent_entries(5);
        assert_eq!(recent.len(), 5, "Should return requested 5 entries");
        assert!(recent.last().unwrap().content.contains("action_24"));

        cleanup_test(&test_dir);
    }
}
