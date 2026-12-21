use chrono::Local;
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::sleep;

use n3xa_core::admin_session::AdminSessionManager;
use n3xa_core::auth::{
    current_admin_auth_generation, init_random_admin_password_at, resolve_auth_store_path,
    set_admin_password_at, validate_admin_auth_configured, JwtConfig,
};
use n3xa_core::bio_isolation::BioIsolation;
use n3xa_core::brain::{is_privileged_execution, Brain};
use n3xa_core::capture;
use n3xa_core::decision::DecisionEngine;
use n3xa_core::flow::FlowManager;
use n3xa_core::ledger::MerkleTreeLedger;
use n3xa_core::mitre;
use n3xa_core::rules::{
    apply_verified_ruleset, parse_and_validate_rules_str, rollback_ruleset, sign_ruleset_file,
    CompiledRuleSet, RuleEngineHandle,
};
use n3xa_core::safe_log::{append_security_log, rotate_daemon_log_if_needed};
use n3xa_core::server::{
    resolve_server_transport_config, resolve_trusted_proxies, run_server_with_transport,
    save_alert_to_disk_atomic, Alert, AlertFlags, BehaviorIndicators, BlockedIp, Metrics,
    SharedState,
};
use n3xa_core::vqs::VariationalQuantumSimulator;
use n3xa_core::zta::ZtaScorer;

fn save_alert_to_disk(alert: &Alert) {
    let log_file = std::path::Path::new("alerts_history.json");
    if let Err(e) = save_alert_to_disk_atomic(log_file, alert) {
        eprintln!("[⚠️] Failed to persist alert history: {}", e);
    }
}

fn append_to_security_log(msg: &str) {
    append_security_log(msg);
}

fn env_flag_enabled(name: &str) -> bool {
    std::env::var(name)
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

fn parse_flag_value(args: &[String], flag: &str) -> Option<String> {
    let mut i = 0;
    while i + 1 < args.len() {
        if args[i] == flag {
            return Some(args[i + 1].clone());
        }
        i += 1;
    }
    None
}

fn try_handle_cli() -> Option<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return None;
    }

    match args[0].as_str() {
        "--version" | "-V" => {
            println!("n3xa {}", env!("CARGO_PKG_VERSION"));
            Some(0)
        }
        "--help" | "-h" => {
            println!(
                "n3xa {} - N3XA Rust Core Security Engine",
                env!("CARGO_PKG_VERSION")
            );
            println!("Usage:");
            println!("  n3xa                              Run live packet/ML/API defense daemon");
            println!("  n3xa --check-ml                   Verify embedded PyO3 Python + ML models");
            println!("  n3xa admin set-password [--generate] [--auth-file PATH]");
            println!(
                "                                    Initialize/rotate Argon2id admin password"
            );
            println!("  n3xa admin check [--auth-file PATH]");
            println!("                                    Verify admin authentication readiness");
            println!("  n3xa rules status [--target PATH] [--ledger PATH]");
            println!("                                    Inspect verified declarative ruleset");
            println!("  n3xa rules validate [<path>] [--ledger PATH]");
            println!("                                    Schema-validate and verify a ruleset");
            println!("  n3xa rules sign <path> [--ledger PATH]");
            println!("                                    Sign a validated ruleset with ML-DSA-65");
            println!("  n3xa rules apply <candidate> [--target PATH] [--ledger PATH]");
            println!("                                    Atomically install a verified ruleset");
            println!("  n3xa rules rollback [--target PATH] [--ledger PATH]");
            println!(
                "                                    Restore newest backup from rules/history/"
            );
            println!(
                "  n3xa keys status [--ledger PATH]  Show FIPS 204 ML-DSA-65 keystore manifest"
            );
            println!("  n3xa keys rotate [--reason TXT]   Rotate active ML-DSA-65 signing key");
            println!(
                "  n3xa keys revoke <KID> [--reason TXT]  Revoke a key ID (rotates if active)"
            );
            println!("  n3xa keys export [--kid KID]      Export public key JSON (never exposes secrets)");
            println!("  n3xa ledger verify [--all-archives] [--ledger PATH]");
            println!("                                    Verify SHA-256 chain & PQC signatures");
            println!("  n3xa ledger archive [--reason TXT] [--ledger PATH]");
            println!(
                "                                    Seal & archive active ledger segment cleanly"
            );
            println!("  n3xa --version                    Print version");
            Some(0)
        }
        "admin" => {
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("");
            let auth_path = parse_flag_value(&args, "--auth-file")
                .map(PathBuf::from)
                .unwrap_or_else(resolve_auth_store_path);

            match sub {
                "check" => match validate_admin_auth_configured(Some(&auth_path)) {
                    Ok(()) => {
                        println!(
                            "{{\"status\":\"ok\",\"auth_file\":\"{}\"}}",
                            auth_path.display()
                        );
                        Some(0)
                    }
                    Err(e) => {
                        eprintln!("Admin authentication check failed: {}", e);
                        Some(1)
                    }
                },
                "set-password" => {
                    let generate = args.iter().any(|a| a == "--generate");
                    if generate {
                        match init_random_admin_password_at(&auth_path) {
                            Ok(pw) => {
                                println!(
                                    "{}",
                                    serde_json::json!({
                                        "status": "initialized",
                                        "username": "admin",
                                        "auth_file": auth_path.display().to_string(),
                                        "initial_password": pw.as_str(),
                                    })
                                );
                                Some(0)
                            }
                            Err(e) => {
                                eprintln!("Failed initializing admin credentials: {}", e);
                                Some(1)
                            }
                        }
                    } else {
                        let pw = if let Ok(env_pw) = std::env::var("N3XA_NEW_ADMIN_PASSWORD") {
                            env_pw
                        } else {
                            use std::io::IsTerminal;
                            if std::io::stdin().is_terminal() {
                                eprint!("Enter new administrator password (min 12 chars): ");
                                let _ = std::io::stderr().flush();
                            }
                            let mut line = String::new();
                            if std::io::stdin().read_line(&mut line).is_err() {
                                eprintln!("Failed reading password from stdin.");
                                return Some(1);
                            }
                            line.trim_end_matches(['\r', '\n']).to_string()
                        };
                        match set_admin_password_at(&auth_path, &pw) {
                            Ok(rot) => {
                                println!(
                                    "{}",
                                    serde_json::json!({
                                        "status": "updated",
                                        "username": "admin",
                                        "auth_file": auth_path.display().to_string(),
                                        "rotation_count": rot,
                                    })
                                );
                                Some(0)
                            }
                            Err(e) => {
                                eprintln!("Failed updating admin password: {}", e);
                                Some(1)
                            }
                        }
                    }
                }
                other => {
                    eprintln!(
                        "Unknown admin subcommand '{}'. Use: set-password, check",
                        other
                    );
                    Some(2)
                }
            }
        }
        "rules" => {
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("status");
            let ledger_path =
                parse_flag_value(&args, "--ledger").unwrap_or_else(|| "ledger.log".to_string());
            let target_path = parse_flag_value(&args, "--target")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    CompiledRuleSet::resolve_default_path(is_privileged_execution())
                        .unwrap_or_else(|_| PathBuf::from("rules/default_rules.toml"))
                });

            match sub {
                "validate" => {
                    let path = args
                        .get(2)
                        .filter(|s| !s.starts_with("--"))
                        .map(PathBuf::from)
                        .unwrap_or_else(|| target_path.clone());
                    let text = match std::fs::read_to_string(&path) {
                        Ok(t) => t,
                        Err(e) => {
                            eprintln!("Failed reading rules file {}: {}", path.display(), e);
                            return Some(1);
                        }
                    };
                    if let Err(e) = parse_and_validate_rules_str(&text) {
                        eprintln!("Schema validation FAILED ({}): {}", path.display(), e);
                        return Some(1);
                    }
                    let ledger_opt = if std::path::Path::new(&ledger_path).exists() {
                        MerkleTreeLedger::try_new(ledger_path.clone()).ok()
                    } else {
                        None
                    };
                    match CompiledRuleSet::load_verified(&path, ledger_opt.as_ref()) {
                        Ok(c) => {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "status": "verified",
                                    "path": path.display().to_string(),
                                    "ruleset_id": c.config.ruleset_id,
                                    "ruleset_version": c.config.ruleset_version,
                                    "sha256": c.sha256,
                                    "signature_verified": c.signature_verified,
                                    "verified_source": c.verified_source,
                                    "rule_count": c.config.rules.len(),
                                }))
                                .unwrap_or_default()
                            );
                            Some(0)
                        }
                        Err(e) => {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "status": "schema_ok_unverified",
                                    "path": path.display().to_string(),
                                    "verification_error": e,
                                }))
                                .unwrap_or_default()
                            );
                            Some(1)
                        }
                    }
                }
                "status" => {
                    let ledger_opt = if std::path::Path::new(&ledger_path).exists() {
                        MerkleTreeLedger::try_new(ledger_path.clone()).ok()
                    } else {
                        None
                    };
                    match CompiledRuleSet::load_verified(&target_path, ledger_opt.as_ref()) {
                        Ok(c) => {
                            let prot = c.config.rules.iter().filter(|r| r.protected).count();
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "status": "ok",
                                    "path": target_path.display().to_string(),
                                    "schema_version": c.config.schema_version,
                                    "ruleset_id": c.config.ruleset_id,
                                    "ruleset_version": c.config.ruleset_version,
                                    "sha256": c.sha256,
                                    "signature_verified": c.signature_verified,
                                    "verified_source": c.verified_source,
                                    "total_rules": c.config.rules.len(),
                                    "protected_rules": prot,
                                }))
                                .unwrap_or_default()
                            );
                            Some(0)
                        }
                        Err(e) => {
                            eprintln!(
                                "Rules status check failed ({}): {}",
                                target_path.display(),
                                e
                            );
                            Some(1)
                        }
                    }
                }
                "sign" => {
                    let path = match args.get(2).filter(|s| !s.starts_with("--")) {
                        Some(p) => PathBuf::from(p),
                        None => {
                            eprintln!("Usage: n3xa rules sign <path> [--ledger PATH]");
                            return Some(2);
                        }
                    };
                    let ledger = match MerkleTreeLedger::try_new(ledger_path) {
                        Ok(l) => l,
                        Err(e) => {
                            eprintln!("Keystore error: {}", e);
                            return Some(1);
                        }
                    };
                    match sign_ruleset_file(&path, &ledger) {
                        Ok(bundle) => {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&bundle).unwrap_or_default()
                            );
                            Some(0)
                        }
                        Err(e) => {
                            eprintln!("Ruleset signing failed: {}", e);
                            Some(1)
                        }
                    }
                }
                "apply" => {
                    let cand = match args.get(2).filter(|s| !s.starts_with("--")) {
                        Some(p) => PathBuf::from(p),
                        None => {
                            eprintln!("Usage: n3xa rules apply <candidate> [--target PATH] [--ledger PATH]");
                            return Some(2);
                        }
                    };
                    let mut ledger = match MerkleTreeLedger::try_new(ledger_path) {
                        Ok(l) => l,
                        Err(e) => {
                            eprintln!("Keystore error: {}", e);
                            return Some(1);
                        }
                    };
                    match apply_verified_ruleset(&cand, &target_path, &mut ledger) {
                        Ok(c) => {
                            println!(
                                "{}",
                                serde_json::json!({
                                    "status": "applied",
                                    "target": target_path.display().to_string(),
                                    "ruleset_version": c.config.ruleset_version,
                                    "sha256": c.sha256,
                                    "rule_count": c.config.rules.len(),
                                })
                            );
                            Some(0)
                        }
                        Err(e) => {
                            eprintln!("Failed applying ruleset: {}", e);
                            Some(1)
                        }
                    }
                }
                "rollback" => {
                    let mut ledger = match MerkleTreeLedger::try_new(ledger_path) {
                        Ok(l) => l,
                        Err(e) => {
                            eprintln!("Keystore error: {}", e);
                            return Some(1);
                        }
                    };
                    match rollback_ruleset(&target_path, &mut ledger) {
                        Ok(c) => {
                            println!(
                                "{}",
                                serde_json::json!({
                                    "status": "rolled_back",
                                    "target": target_path.display().to_string(),
                                    "ruleset_version": c.config.ruleset_version,
                                    "sha256": c.sha256,
                                })
                            );
                            Some(0)
                        }
                        Err(e) => {
                            eprintln!("Failed rolling back ruleset: {}", e);
                            Some(1)
                        }
                    }
                }
                other => {
                    eprintln!(
                        "Unknown rules subcommand '{}'. Use: status, validate, sign, apply, rollback",
                        other
                    );
                    Some(2)
                }
            }
        }
        "--check-ml" => match Brain::new() {
            Ok(_) => {
                println!(
                    "{{\"status\":\"ok\",\"version\":\"{}\",\"embedded_pyo3\":true}}",
                    env!("CARGO_PKG_VERSION")
                );
                Some(0)
            }
            Err(e) => {
                eprintln!("N3XA ML/PyO3 initialization error: {}", e);
                Some(1)
            }
        },
        "keys" => {
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("status");
            let ledger_path =
                parse_flag_value(&args, "--ledger").unwrap_or_else(|| "ledger.log".to_string());
            let reason =
                parse_flag_value(&args, "--reason").unwrap_or_else(|| "operator-cli".to_string());

            let mut ledger = match MerkleTreeLedger::try_new(ledger_path) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("Keystore error: {}", e);
                    return Some(1);
                }
            };

            match sub {
                "status" => match serde_json::to_string_pretty(ledger.keystore_manifest()) {
                    Ok(json) => {
                        println!("{}", json);
                        Some(0)
                    }
                    Err(e) => {
                        eprintln!("Failed to serialize keystore manifest: {}", e);
                        Some(1)
                    }
                },
                "rotate" => match ledger.rotate_key(&reason) {
                    Ok(new_kid) => {
                        println!("{{\"status\":\"rotated\",\"active_kid\":\"{}\"}}", new_kid);
                        Some(0)
                    }
                    Err(e) => {
                        eprintln!("Key rotation failed: {}", e);
                        Some(1)
                    }
                },
                "revoke" => {
                    let kid = match args.get(2) {
                        Some(k) if !k.starts_with("--") => k.clone(),
                        _ => {
                            eprintln!(
                                "Usage: n3xa keys revoke <KID> [--reason TEXT] [--ledger PATH]"
                            );
                            return Some(2);
                        }
                    };
                    match ledger.revoke_key(&kid, &reason) {
                        Ok(replacement) => {
                            let rep_json = match replacement {
                                Some(r) => format!("\"{}\"", r),
                                None => String::from("null"),
                            };
                            println!(
                                "{{\"status\":\"revoked\",\"revoked_kid\":\"{}\",\"replacement_kid\":{}}}",
                                kid, rep_json
                            );
                            Some(0)
                        }
                        Err(e) => {
                            eprintln!("Key revocation failed: {}", e);
                            Some(1)
                        }
                    }
                }
                "export" => {
                    let kid = parse_flag_value(&args, "--kid");
                    match ledger.export_public_key(kid.as_deref()) {
                        Ok(pub_exp) => match serde_json::to_string_pretty(&pub_exp) {
                            Ok(json) => {
                                println!("{}", json);
                                Some(0)
                            }
                            Err(e) => {
                                eprintln!("Export serialization failed: {}", e);
                                Some(1)
                            }
                        },
                        Err(e) => {
                            eprintln!("Public key export failed: {}", e);
                            Some(1)
                        }
                    }
                }
                other => {
                    eprintln!(
                        "Unknown keys subcommand '{}'. Use: status, rotate, revoke, export",
                        other
                    );
                    Some(2)
                }
            }
        }
        "ledger" => {
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("verify");
            let ledger_path =
                parse_flag_value(&args, "--ledger").unwrap_or_else(|| "ledger.log".to_string());
            if !std::path::Path::new(&ledger_path).exists() {
                eprintln!("Ledger file '{}' does not exist.", ledger_path);
                return Some(1);
            }
            let mut ledger = match MerkleTreeLedger::try_new(ledger_path) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("Keystore error: {}", e);
                    return Some(1);
                }
            };
            match sub {
                "verify" => {
                    let all_archives = args.iter().any(|a| a == "--all-archives");
                    if all_archives {
                        let report = ledger.audit_chain_with_archives();
                        match serde_json::to_string_pretty(&report) {
                            Ok(json) => println!("{}", json),
                            Err(e) => {
                                eprintln!("Failed to serialize archive audit report: {}", e);
                                return Some(1);
                            }
                        }
                        Some(if report.chain_intact { 0 } else { 1 })
                    } else {
                        let report = ledger.audit_full_chain();
                        match serde_json::to_string_pretty(&report) {
                            Ok(json) => println!("{}", json),
                            Err(e) => {
                                eprintln!("Failed to serialize audit report: {}", e);
                                return Some(1);
                            }
                        }
                        Some(if report.chain_intact { 0 } else { 1 })
                    }
                }
                "archive" => {
                    let reason = parse_flag_value(&args, "--reason")
                        .unwrap_or_else(|| "operator-archive".to_string());
                    match ledger.archive_active_ledger(&reason) {
                        Ok(Some(manifest)) => {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&manifest).unwrap_or_default()
                            );
                            Some(0)
                        }
                        Ok(None) => {
                            println!(
                                "{{\"status\":\"skipped\",\"reason\":\"active ledger is empty\"}}"
                            );
                            Some(0)
                        }
                        Err(e) => {
                            eprintln!("Ledger archival failed: {}", e);
                            Some(1)
                        }
                    }
                }
                other => {
                    eprintln!(
                        "Unknown ledger subcommand '{}'. Use: verify, archive",
                        other
                    );
                    Some(2)
                }
            }
        }
        other => {
            eprintln!("Unknown argument '{}'. Run 'n3xa --help' for usage.", other);
            Some(2)
        }
    }
}

#[tokio::main]
async fn main() {
    if let Some(code) = try_handle_cli() {
        std::process::exit(code);
    }

    println!("=========================================");
    println!("    N3XA RUST CORE SECURITY PLATFORM     ");
    println!("=========================================");

    let is_priv = is_privileged_execution();
    #[cfg(target_os = "linux")]
    if is_priv {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(exe) = std::env::current_exe() {
            if let Ok(meta) = std::fs::metadata(&exe) {
                let mode = meta.permissions().mode() & 0o777;
                if (mode & 0o002) != 0 {
                    eprintln!(
                        "CRITICAL SECURITY ERROR: Binary {} is world-writable while running with elevated privileges!",
                        exe.display()
                    );
                    std::process::exit(1);
                }
                if (mode & 0o005) != 0 {
                    eprintln!(
                        "[⚠️] SECURITY NOTICE: Privileged binary {} has world read/exec bits ({:03o}). Prefer `chown root:n3xa && chmod 0750` for CAP_NET_RAW deployments.",
                        exe.display(),
                        mode
                    );
                }
            }
        }
    }

    if let Err(e) = validate_admin_auth_configured(None) {
        eprintln!("CRITICAL AUTHENTICATION CONFIGURATION ERROR: {}", e);
        std::process::exit(1);
    }

    let flow_timeout = std::env::var("N3XA_FLOW_TIMEOUT")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|&t| t.is_finite() && t > 0.0)
        .unwrap_or(5.0);
    let ips_mode_initial = env_flag_enabled("N3XA_IPS_MODE");
    let ledger_log_all = env_flag_enabled("N3XA_LEDGER_LOG_ALL_FLOWS");

    let mut fm_inner = FlowManager::new(flow_timeout);
    let zta_scorer = ZtaScorer::new();
    let bio_isolation = Arc::new(Mutex::new(BioIsolation::new(String::from(
        "blocked_ips.json",
    ))));
    let vqs = VariationalQuantumSimulator::new();

    let ledger_instance = match MerkleTreeLedger::try_new(String::from("ledger.log")) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("CRITICAL CRYPTOGRAPHIC KEYSTORE ERROR: {}", e);
            std::process::exit(1);
        }
    };

    let rules_path = match CompiledRuleSet::resolve_default_path(is_priv) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("CRITICAL RULE ENGINE ERROR: {}", e);
            std::process::exit(1);
        }
    };
    let initial_ruleset = match CompiledRuleSet::load_verified(&rules_path, Some(&ledger_instance))
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!(
                "CRITICAL RULE VERIFICATION ERROR ({}): {}",
                rules_path.display(),
                e
            );
            std::process::exit(1);
        }
    };
    fm_inner.set_http_patterns(
        initial_ruleset.config.telemetry.max_payload_inspect_bytes,
        initial_ruleset.config.telemetry.http_sqli_patterns.clone(),
        initial_ruleset.config.telemetry.http_xss_patterns.clone(),
    );
    let flow_manager = Arc::new(Mutex::new(fm_inner));
    let rule_engine = Arc::new(RuleEngineHandle::new(rules_path, initial_ruleset));

    let active_kid = ledger_instance.active_kid().to_string();
    let ledger = Arc::new(tokio::sync::Mutex::new(ledger_instance));

    let jwt_config = match JwtConfig::new() {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("CRITICAL SECURITY CONFIGURATION ERROR: {}", e);
            std::process::exit(1);
        }
    };
    let server_transport = match resolve_server_transport_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}", e);
            std::process::exit(1);
        }
    };
    let trusted_proxies = resolve_trusted_proxies();
    let decision_engine = DecisionEngine::new();
    let admin_sessions = Arc::new(RwLock::new(AdminSessionManager::new()));

    println!("Initializing Python ML Brain...");
    let brain = match Brain::new() {
        Ok(b) => {
            println!("Python ML Brain initialized successfully.");
            Arc::new(b)
        }
        Err(e) => {
            eprintln!("CRITICAL ERROR: Failed to initialize Python Brain: {:?}", e);
            eprintln!("Ensure the virtual environment dependencies are installed (`pip install -r requirements.txt`) and verified models exist.");
            std::process::exit(1);
        }
    };

    let auth_store_path = resolve_auth_store_path();
    let initial_auth_gen = current_admin_auth_generation(Some(&auth_store_path)).unwrap_or(1);

    let state = Arc::new(RwLock::new(SharedState {
        metrics: Metrics {
            threat_confidence: 0.0,
            anomaly_status: String::from("Normal"),
            traffic_state: String::from("Low"),
            zero_day_indicator: String::from("None"),
            kill_chain_stage: String::from("Normal"),
        },
        behavior_indicators: BehaviorIndicators {
            packet_flood: false,
            high_bandwidth: false,
            abnormal_flow: false,
        },
        blocked_ips: Vec::new(),
        alerts: Vec::new(),
        ips_mode: ips_mode_initial,
        jwt_config,
        admin_sessions: admin_sessions.clone(),
        auth_store_path,
        current_auth_generation: Arc::new(std::sync::atomic::AtomicU64::new(initial_auth_gen)),
        trusted_proxies,
        ledger: ledger.clone(),
        rule_engine: Arc::clone(&rule_engine),
        brain: Some(Arc::clone(&brain)),
        flow_manager: Some(Arc::clone(&flow_manager)),
    }));

    println!("Initializing Packet Sniffer...");
    capture::start_capture(Arc::clone(&flow_manager));

    let state_clone = Arc::clone(&state);
    let server_handle = tokio::spawn(async move {
        run_server_with_transport(state_clone, server_transport).await;
    });

    let mut evaluated_flows: HashMap<String, (u32, u64)> = HashMap::new();
    let daemon_log_path = std::env::var("N3XA_DAEMON_LOG_FILE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let mut last_daemon_log_check_ms: u64 = 0;

    println!(
        "N3XA Core v{} running (Mode: {}, Key ID: {}). Monitoring network activity...",
        env!("CARGO_PKG_VERSION"),
        if ips_mode_initial {
            "IPS Active"
        } else {
            "IDS Passive"
        },
        active_kid
    );
    append_to_security_log(&format!(
        "N3XA Core v{} started (mode={}, active_kid={})",
        env!("CARGO_PKG_VERSION"),
        if ips_mode_initial { "IPS" } else { "IDS" },
        active_kid
    ));

    let mut last_admin_eval_ms: u64 = 0;

    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    loop {
        #[cfg(unix)]
        let term_fut = async {
            if let Some(ref mut s) = sigterm {
                s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        #[cfg(not(unix))]
        let term_fut = std::future::pending::<()>();

        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("\n[*] SIGINT received. Stopping N3XA Core cleanly...");
                append_to_security_log("N3XA Core shutting down gracefully (SIGINT)");
                break;
            }
            _ = term_fut => {
                println!("\n[*] SIGTERM received. Stopping N3XA Core cleanly...");
                append_to_security_log("N3XA Core shutting down gracefully (SIGTERM)");
                break;
            }
            _ = sleep(Duration::from_millis(500)) => {}
        }

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        if let Some(ref dpath) = daemon_log_path {
            if now_ms.saturating_sub(last_daemon_log_check_ms) >= 15_000 {
                last_daemon_log_check_ms = now_ms;
                if let Err(e) = rotate_daemon_log_if_needed(dpath) {
                    eprintln!("[⚠️] Daemon log rotation check warning: {}", e);
                }
            }
        }

        // --- Admin Session Profiling ---
        if now_ms.saturating_sub(last_admin_eval_ms) >= 3000 {
            last_admin_eval_ms = now_ms;
            let mut admin_features_to_check = Vec::new();
            {
                let mut mgr = admin_sessions.write().unwrap_or_else(|e| e.into_inner());
                mgr.prune_expired();
                for session in mgr.get_active_sessions() {
                    admin_features_to_check.push((
                        session.session_id.clone(),
                        session.user.clone(),
                        session.get_features(),
                    ));
                }
            }

            for (sess_id, user, feats) in admin_features_to_check {
                match brain.predict_admin_session(feats, &sess_id) {
                    Ok(res) => {
                        if res.anomaly_score == -1 {
                            let alert = Alert {
                                timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                                source_ip: format!("User: {}", user),
                                dest_ip: String::from("N3XA Core"),
                                prediction: String::from("Anomalous Admin Session"),
                                confidence: 100.0,
                                reason: format!(
                                    "[AI Agent] Anomalous privileged admin session detected for user '{}' (session {}).",
                                    user, sess_id
                                ),
                                flags: AlertFlags {
                                    burst: false,
                                    high_bandwidth: false,
                                    anomaly: true,
                                    zero_day: false,
                                    behavioral_error: 0.0,
                                    stage: String::from("Insider Threat"),
                                },
                                triggered_rule_ids: vec![String::from("BEH-ADMIN-ANOMALY-001")],
                                detection_method: String::from("ml_isolation_forest"),
                                classification_state: String::from("MALICIOUS"),
                                recommended_response: String::from("revoke_session"),
                                response_executed: false,
                            };
                            {
                                let mut s = state.write().unwrap_or_else(|e| e.into_inner());
                                s.alerts.insert(0, alert.clone());
                                s.alerts.truncate(50);
                                s.metrics.threat_confidence = s.metrics.threat_confidence.max(90.0);
                                s.metrics.anomaly_status = String::from("Detected");
                            }
                            save_alert_to_disk(&alert);
                            append_to_security_log(&format!(
                                "ADMIN ANOMALY DETECTED for user {} (session {})",
                                user, sess_id
                            ));
                            let mut ledger_lock = ledger.lock().await;
                            if let Err(e) =
                                ledger_lock.append_event(&format!("admin:{}", user), 1.0, 100.0)
                            {
                                eprintln!("[⚠️] Failed to record admin anomaly in ledger: {}", e);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Error predicting admin session {}: {:?}", sess_id, e);
                    }
                }
            }
        }

        // --- Network Flow Processing (expire stale flows even when idle) ---
        let mut flows_to_process = Vec::new();
        {
            let mut fm = flow_manager.lock().unwrap_or_else(|e| e.into_inner());
            let finished = fm.prune_expired_flows();
            for f in finished {
                flows_to_process.push((f, true));
            }

            for (key, flow) in fm.active_flows.iter() {
                let should_evaluate = match evaluated_flows.get(key) {
                    None => true,
                    Some(&(last_count, last_time)) => {
                        flow.packet_count >= last_count + 5 || now_ms >= last_time + 3000
                    }
                };
                if should_evaluate {
                    flows_to_process.push((flow.clone(), false));
                }
            }
        }

        // Bound evaluated_flows map against stale keys
        if evaluated_flows.len() > 10_000 {
            evaluated_flows.retain(|_, (_, ts)| now_ms.saturating_sub(*ts) < 60_000);
        }

        if flows_to_process.is_empty() {
            continue;
        }

        for (flow, is_finished) in flows_to_process {
            let key = format!(
                "{}-{}-{}-{}-{}",
                flow.src_ip, flow.dst_ip, flow.src_port, flow.dst_port, flow.proto
            );

            if !is_finished {
                evaluated_flows.insert(key.clone(), (flow.packet_count, now_ms));
            } else {
                evaluated_flows.remove(&key);
            }

            let features = flow.get_features();
            let ml_result = match brain.predict(features.clone(), &flow.src_ip) {
                Ok(res) => res,
                Err(e) => {
                    eprintln!("Error executing ML prediction: {:?}", e);
                    continue;
                }
            };

            let effective_xgb_conf = if ml_result.label != "BENIGN" {
                ml_result.confidence
            } else {
                0.0
            };
            let decision = decision_engine.evaluate(
                effective_xgb_conf,
                ml_result.anomaly_score,
                ml_result.behavioral_error,
                &flow.src_ip,
                &ml_result.label,
            );

            let zta_score = zta_scorer.score_identity(&flow.src_ip, flow.dst_port);
            let duration = features.get("Flow Duration").copied().unwrap_or(1.0);
            let packet_rate = features.get("Flow Packets/s").copied().unwrap_or(0.0);
            let vqs_confidence =
                vqs.generate_confidence(duration, packet_rate, decision.confidence / 100.0) * 100.0;

            let agent_decision = match brain.agent_evaluate(
                &ml_result.label,
                ml_result.confidence,
                ml_result.anomaly_score,
                ml_result.behavioral_error,
                zta_score,
                vqs_confidence / 100.0,
                &flow.src_ip,
                &flow.dst_ip,
                flow.dst_port as u16,
                &ml_result.triggered_rule_ids,
                &ml_result.detection_method,
                &ml_result.classification_state,
                &ml_result.observed_evidence,
                &ml_result.recommended_response,
            ) {
                Ok(dec) => dec,
                Err(e) => {
                    eprintln!("Error executing AI Agent decision: {:?}", e);
                    continue;
                }
            };

            let final_confidence = (agent_decision.confidence * 100.0).round();
            let is_attack = agent_decision.should_block;

            if is_attack || ledger_log_all {
                let mut ledger_lock = ledger.lock().await;
                if let Err(e) = ledger_lock.append_event(&flow.src_ip, zta_score, final_confidence)
                {
                    eprintln!("[⚠️] Failed to record flow event in ledger: {}", e);
                }
            }

            let stage = if !is_attack {
                String::from("Normal")
            } else if agent_decision.is_zero_day {
                String::from("Unknown (Behavioral)")
            } else {
                mitre::get_stage(&ml_result.label).to_string()
            };

            let bytes_s = features.get("Flow Bytes/s").copied().unwrap_or(0.0);

            // Evaluate host firewall isolation OUTSIDE SharedState write lock when warranted.
            let mut executed_isolation = false;
            let (ips_enabled_now, already_blocked) = {
                let s = state.read().unwrap_or_else(|e| e.into_inner());
                (
                    s.ips_mode,
                    s.blocked_ips.iter().any(|b| b.ip == flow.src_ip),
                )
            };
            if is_attack
                && ips_enabled_now
                && final_confidence > 25.0
                && !already_blocked
                && !n3xa_core::bio_isolation::is_protected_infrastructure(&flow.src_ip)
            {
                let bio_lock = bio_isolation.lock().unwrap_or_else(|e| e.into_inner());
                executed_isolation = matches!(
                    bio_lock.isolate(&flow.src_ip, final_confidence / 100.0),
                    Ok(true)
                );
            }

            {
                let mut s = state.write().unwrap_or_else(|e| e.into_inner());
                s.metrics.traffic_state = if bytes_s > 50000.0 {
                    String::from("High")
                } else if bytes_s > 5000.0 {
                    String::from("Medium")
                } else {
                    String::from("Low")
                };

                if is_attack && final_confidence > 0.0 {
                    let flags = AlertFlags {
                        burst: flow.packet_count > 100,
                        high_bandwidth: bytes_s > 50000.0,
                        anomaly: ml_result.anomaly_score == -1,
                        zero_day: agent_decision.is_zero_day,
                        behavioral_error: (ml_result.behavioral_error * 100.0).round() / 100.0,
                        stage: stage.clone(),
                    };

                    let prediction_label = if agent_decision.is_zero_day {
                        String::from("Zero-Day Anomaly")
                    } else if ml_result.label == "BENIGN" {
                        String::from("Rule-Triggered Threat")
                    } else {
                        ml_result.label.clone()
                    };

                    let alert = Alert {
                        timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                        source_ip: flow.src_ip.clone(),
                        dest_ip: flow.dst_ip.clone(),
                        prediction: prediction_label,
                        confidence: final_confidence,
                        reason: agent_decision.reason.clone(),
                        flags,
                        triggered_rule_ids: agent_decision.triggered_rule_ids.clone(),
                        detection_method: agent_decision.detection_method.clone(),
                        classification_state: agent_decision.classification_state.clone(),
                        recommended_response: agent_decision.recommended_response.clone(),
                        response_executed: executed_isolation,
                    };

                    s.alerts.insert(0, alert.clone());
                    s.alerts.truncate(50);
                    s.metrics.threat_confidence = final_confidence;
                    s.metrics.anomaly_status =
                        if ml_result.anomaly_score == -1 || ml_result.behavioral_error > 0.5 {
                            String::from("Detected")
                        } else {
                            String::from("Normal")
                        };
                    s.metrics.kill_chain_stage = stage.clone();
                    s.metrics.zero_day_indicator = if agent_decision.is_zero_day {
                        String::from("Alert")
                    } else {
                        String::from("None")
                    };
                    s.behavior_indicators.packet_flood = flow.packet_count > 100;
                    s.behavior_indicators.high_bandwidth = bytes_s > 50000.0;
                    s.behavior_indicators.abnormal_flow = ml_result.behavioral_error > 0.5;

                    if executed_isolation && !s.blocked_ips.iter().any(|b| b.ip == flow.src_ip) {
                        if s.blocked_ips.len() >= 10_000 {
                            let excess = s.blocked_ips.len() + 1 - 10_000;
                            s.blocked_ips.drain(0..excess);
                        }
                        s.blocked_ips.push(BlockedIp {
                            ip: flow.src_ip.clone(),
                            time: Local::now().format("%H:%M:%S").to_string(),
                            reason: agent_decision.reason.clone(),
                        });
                    }

                    drop(s);
                    save_alert_to_disk(&alert);
                    append_to_security_log(&format!(
                        "SYSTEM_ALERT: {} | Src: {} | Conf: {}% | Stage: {} | Rules: {:?} | Method: {} | State: {} | Executed: {}",
                        alert.prediction,
                        alert.source_ip,
                        alert.confidence,
                        stage,
                        alert.triggered_rule_ids,
                        alert.detection_method,
                        alert.classification_state,
                        executed_isolation
                    ));
                    if executed_isolation {
                        println!(
                            "[🔒] BIOLOGICAL ISOLATION TRIGGERED for IP: {}",
                            flow.src_ip
                        );
                        append_to_security_log(&format!(
                            "IP Blocked: {} - Reason: {}",
                            flow.src_ip, agent_decision.reason
                        ));
                    }
                } else {
                    let current_conf = s.metrics.threat_confidence;
                    s.metrics.threat_confidence = if current_conf > 4.0 {
                        (current_conf * 0.88).max(4.0)
                    } else {
                        4.0
                    };
                    if s.metrics.threat_confidence <= 8.0 {
                        s.metrics.anomaly_status = String::from("Normal");
                        s.metrics.kill_chain_stage = String::from("Normal");
                        s.metrics.zero_day_indicator = String::from("None");
                        s.behavior_indicators.packet_flood = false;
                        s.behavior_indicators.high_bandwidth = false;
                        s.behavior_indicators.abnormal_flow = false;
                    }
                }
            }
        }
    }

    server_handle.abort();
}
