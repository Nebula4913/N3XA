use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::{Arc, RwLock, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::sleep;
use chrono::Local;

use n3xa_core::flow::FlowManager;
use n3xa_core::zta::ZtaScorer;
use n3xa_core::bio_isolation::BioIsolation;
use n3xa_core::vqs::VariationalQuantumSimulator;
use n3xa_core::ledger::MerkleTreeLedger;
use n3xa_core::mitre;
use n3xa_core::decision::DecisionEngine;
use n3xa_core::brain::Brain;
use n3xa_core::capture;
use n3xa_core::server::{SharedState, Metrics, BehaviorIndicators, BlockedIp, Alert, AlertFlags, run_server};
use n3xa_core::auth::JwtConfig;
use n3xa_core::admin_session::AdminSessionManager;

fn save_alert_to_disk(alert: &Alert) {
    let log_file = std::path::Path::new("alerts_history.json");
    let _ = n3xa_core::server::save_alert_to_disk_atomic(log_file, alert);
}

fn append_to_security_log(msg: &str) {
    let log_file = "n3xa_security.log";
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(log_file) {
        let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let _ = writeln!(file, "{} - INFO - {}", timestamp, msg);
    }
}

#[tokio::main]
async fn main() {
    println!("=========================================");
    println!("    N3XA RUST CORE SECURITY PLATFORM     ");
    println!("=========================================");

    // Initialize Rust Engines & Auth first
    let flow_manager = Arc::new(Mutex::new(FlowManager::new(2.0)));
    let zta_scorer = ZtaScorer::new();
    let bio_isolation = Arc::new(Mutex::new(BioIsolation::new(String::from("blocked_ips.json"))));
    let vqs = VariationalQuantumSimulator::new();
    let ledger = Arc::new(tokio::sync::Mutex::new(MerkleTreeLedger::new(String::from("ledger.log"))));
    let decision_engine = DecisionEngine::new();
    let jwt_config = match JwtConfig::new() {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("CRITICAL SECURITY CONFIGURATION ERROR: {}", e);
            std::process::exit(1);
        }
    };
    let admin_sessions = Arc::new(RwLock::new(AdminSessionManager::new()));

    // Initialize Shared API State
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
        ips_mode: false,
        jwt_config,
        admin_sessions: admin_sessions.clone(),
        ledger: ledger.clone(),
    }));

    // Initialize Python ML Brain
    println!("Initializing Python ML Brain...");
    let brain = match Brain::new() {
        Ok(b) => {
            println!("Python ML Brain initialized successfully.");
            Arc::new(b)
        }
        Err(e) => {
            eprintln!("CRITICAL ERROR: Failed to initialize Python Brain: {:?}", e);
            eprintln!("Please check python installation and behavior_model/brain.py dependencies.");
            std::process::exit(1);
        }
    };

    // Start Packet Capture
    println!("Initializing Packet Sniffer...");
    capture::start_capture(Arc::clone(&flow_manager));

    // Start Axum HTTP Server
    let state_clone = Arc::clone(&state);
    tokio::spawn(async move {
        run_server(state_clone).await;
    });

    // Keep track of evaluated flows to prevent redundant checks
    let mut evaluated_flows: HashMap<String, (u32, u64)> = HashMap::new();

    println!("N3XA Core engines running. Monitoring network activity...");
    append_to_security_log("N3XA Core engine started");

    let mut last_admin_eval_ms: u64 = 0;

    loop {
        sleep(Duration::from_millis(500)).await;

        let fm_len = {
            let fm = flow_manager.lock().unwrap();
            fm.active_flows.len()
        };

        let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;

        // --- Admin Session Profiling (Decoupled & periodic, prunes expired sessions) ---
        if now_ms.saturating_sub(last_admin_eval_ms) >= 3000 {
            last_admin_eval_ms = now_ms;
            let mut admin_features_to_check = Vec::new();
            {
                let mut mgr = admin_sessions.write().unwrap();
                mgr.prune_expired();
                for session in mgr.get_active_sessions() {
                    admin_features_to_check.push((session.session_id.clone(), session.user.clone(), session.get_features()));
                }
            }

            for (sess_id, user, feats) in admin_features_to_check {
                match brain.predict_admin_session(feats, &sess_id) {
                    Ok(res) => {
                        if res.anomaly_score == -1 {
                            // Alert on anomalous admin session
                            let mut s = state.write().unwrap();
                            let alert = Alert {
                                timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                                source_ip: format!("User: {}", user),
                                dest_ip: String::from("N3XA Core"),
                                prediction: String::from("Anomalous Admin Session"),
                                confidence: 100.0,
                                flags: AlertFlags {
                                    burst: false,
                                    high_bandwidth: false,
                                    anomaly: true,
                                    zero_day: false,
                                    behavioral_error: 0.0,
                                    stage: String::from("Insider Threat"),
                                }
                            };
                            s.alerts.insert(0, alert.clone());
                            s.alerts.truncate(50);
                            save_alert_to_disk(&alert);
                            append_to_security_log(&format!("ADMIN ANOMALY DETECTED for user {} (session {})", user, sess_id));
                            s.metrics.threat_confidence = s.metrics.threat_confidence.max(90.0);
                            s.metrics.anomaly_status = String::from("Detected");
                        }
                    },
                    Err(e) => {
                        eprintln!("Error predicting admin session {}: {:?}", sess_id, e);
                    }
                }
            }
        }

        // --- Network Flow Processing ---
        let mut flows_to_process = Vec::new();
        {
            let mut fm = flow_manager.lock().unwrap();

            let finished = fm.pop_finished_flows();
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

        if flows_to_process.is_empty() {
            continue;
        }

        for (flow, is_finished) in flows_to_process {
            let key = format!("{}-{}-{}-{}-{}", flow.src_ip, flow.dst_ip, flow.src_port, flow.dst_port, flow.proto);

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

            let effective_xgb_conf = if ml_result.label != "BENIGN" { ml_result.confidence } else { 0.0 };
            let decision = decision_engine.evaluate(
                effective_xgb_conf,
                ml_result.anomaly_score,
                ml_result.behavioral_error,
                &flow.src_ip,
                &ml_result.label
            );

            let zta_score = zta_scorer.score_identity(&flow.src_ip, flow.dst_port);
            let duration = features.get("Flow Duration").copied().unwrap_or(1.0);
            let packet_rate = features.get("Flow Packets/s").copied().unwrap_or(0.0);
            let vqs_confidence = vqs.generate_confidence(duration, packet_rate, decision.confidence / 100.0) * 100.0;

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
            ) {
                Ok(dec) => dec,
                Err(e) => {
                    eprintln!("Error executing AI Agent decision: {:?}", e);
                    continue;
                }
            };

            let final_confidence = (agent_decision.confidence * 100.0).round();

            {
                let mut ledger_lock = ledger.lock().await;
                let _ = ledger_lock.append_event(&flow.src_ip, zta_score, final_confidence);
            }

            let is_attack = agent_decision.should_block;
            let mut s = state.write().unwrap();

            let stage = if !is_attack {
                String::from("Normal")
            } else if agent_decision.is_zero_day {
                String::from("Unknown (Behavioral)")
            } else {
                mitre::get_stage(&ml_result.label).to_string()
            };

            let bytes_s = features.get("Flow Bytes/s").copied().unwrap_or(0.0);
            s.metrics.traffic_state = if bytes_s > 50000.0 {
                String::from("High")
            } else if bytes_s > 5000.0 {
                String::from("Medium")
            } else {
                String::from("Low")
            };

            if is_attack && final_confidence > 0.0 {
                let flags = AlertFlags {
                    burst: false,
                    high_bandwidth: bytes_s > 50000.0,
                    anomaly: ml_result.anomaly_score == -1,
                    zero_day: agent_decision.is_zero_day,
                    behavioral_error: (ml_result.behavioral_error * 100.0).round() / 100.0,
                    stage: stage.clone(),
                };

                let alert = Alert {
                    timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                    source_ip: flow.src_ip.clone(),
                    dest_ip: flow.dst_ip.clone(),
                    prediction: if agent_decision.is_zero_day { String::from("Zero-Day Anomaly") } else { ml_result.label.clone() },
                    confidence: final_confidence,
                    flags,
                };

                s.alerts.insert(0, alert.clone());
                s.alerts.truncate(50);
                save_alert_to_disk(&alert);
                append_to_security_log(&format!("SYSTEM_ALERT: {} | Src: {} | Conf: {}% | Stage: {}", alert.prediction, alert.source_ip, alert.confidence, stage));

                s.metrics.threat_confidence = final_confidence;
                s.metrics.anomaly_status = if ml_result.anomaly_score == -1 || ml_result.behavioral_error > 0.5 {
                    String::from("Detected")
                } else {
                    String::from("Normal")
                };
                s.metrics.kill_chain_stage = stage;
                s.metrics.zero_day_indicator = if agent_decision.is_zero_day { String::from("Alert") } else { String::from("None") };

                s.behavior_indicators.packet_flood = flow.packet_count > 100;
                s.behavior_indicators.high_bandwidth = bytes_s > 50000.0;
                s.behavior_indicators.abnormal_flow = ml_result.behavioral_error > 0.5;

                if s.ips_mode && final_confidence > 25.0 && !n3xa_core::bio_isolation::is_protected_infrastructure(&flow.src_ip) {
                    let bio_lock = bio_isolation.lock().unwrap();
                    if let Ok(true) = bio_lock.isolate(&flow.src_ip, final_confidence / 100.0) {
                        let exists = s.blocked_ips.iter().any(|b| b.ip == flow.src_ip);
                        if !exists {
                            let block_entry = BlockedIp {
                                ip: flow.src_ip.clone(),
                                time: Local::now().format("%H:%M:%S").to_string(),
                                reason: agent_decision.reason.clone(),
                            };
                            println!("[🔒] BIOLOGICAL ISOLATION TRIGGERED for IP: {}", flow.src_ip);
                            append_to_security_log(&format!("IP Blocked: {} - Reason: {}", flow.src_ip, agent_decision.reason));
                            s.blocked_ips.push(block_entry);
                        }
                    }
                }
            } else {
                // Smooth exponential decay back to nominal low baseline (4.0%) when traffic is normal
                let current_conf = s.metrics.threat_confidence;
                if current_conf > 4.0 {
                    s.metrics.threat_confidence = (current_conf * 0.88).max(4.0);
                } else {
                    s.metrics.threat_confidence = 4.0;
                }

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
