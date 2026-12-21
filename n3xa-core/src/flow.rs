use pyo3::prelude::*;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_MAX_ACTIVE_FLOWS: usize = 50_000;
const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_PSH: u8 = 0x08;
const TCP_FLAG_ACK: u8 = 0x10;

/// Per-packet transport and bounded cleartext L7 payload telemetry passed from capture.
pub struct PacketTelemetry<'a> {
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u32,
    pub dst_port: u32,
    pub proto: u32,
    pub length: u32,
    pub tcp_flags: u8,
    pub payload_sample: &'a [u8],
}

fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

/// Runtime-configurable bounded cleartext HTTP inspection settings loaded from rules TOML.
#[derive(Clone, Debug)]
pub struct HttpInspectionConfig {
    pub max_bytes: usize,
    pub sqli_patterns: Vec<String>,
    pub xss_patterns: Vec<String>,
}

impl Default for HttpInspectionConfig {
    fn default() -> Self {
        Self {
            max_bytes: 512,
            sqli_patterns: [
                "union select",
                "union all select",
                "' or '1'='1",
                "' or 1=1",
                "\" or 1=1",
                "or 1=1--",
                "'; drop table",
                "; drop table",
                "information_schema",
                "waitfor delay",
                "benchmark(",
                "and sleep(",
                "' union select",
            ]
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
            xss_patterns: [
                "<script",
                "</script>",
                "javascript:",
                "onerror=",
                "onload=",
                "onfocus=",
                "document.cookie",
                "<svg/onload",
                "<iframe",
                "alert(",
            ]
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        }
    }
}

/// Decode ASCII URL escapes (`%XX` and `+`) and normalize to lowercase within a
/// bounded buffer for safe, linear-time cleartext HTTP inspection.
fn normalize_http_sample(payload: &[u8], max_bytes: usize) -> String {
    let limit = max_bytes.clamp(64, 4096);
    let slice = &payload[..payload.len().min(limit)];
    let mut out = String::with_capacity(slice.len());
    let mut i = 0;
    while i < slice.len() {
        match slice[i] {
            b'+' => {
                out.push(' ');
                i += 1;
            }
            b'%' if i + 2 < slice.len() => {
                let h1 = (slice[i + 1] as char).to_digit(16);
                let h2 = (slice[i + 2] as char).to_digit(16);
                if let (Some(a), Some(b)) = (h1, h2) {
                    let byte = ((a << 4) | b) as u8;
                    if byte.is_ascii() && !byte.is_ascii_control() {
                        out.push((byte as char).to_ascii_lowercase());
                    } else {
                        out.push(' ');
                    }
                    i += 3;
                    continue;
                }
                out.push('%');
                i += 1;
            }
            b if b.is_ascii() => {
                out.push((b as char).to_ascii_lowercase());
                i += 1;
            }
            _ => {
                out.push(' ');
                i += 1;
            }
        }
    }
    out
}

/// Bounded cleartext HTTP L7 indicator check returning `(sqli_hits, xss_hits, started_http, completed_headers)`.
fn inspect_http_l7_with_config(
    payload: &[u8],
    cfg: &HttpInspectionConfig,
) -> (u32, u32, bool, bool) {
    if payload.is_empty() {
        return (0, 0, false, false);
    }

    let limit = cfg.max_bytes.clamp(64, 4096);
    let raw_str = String::from_utf8_lossy(&payload[..payload.len().min(limit)]);
    let completed_headers = raw_str.contains("\r\n\r\n") || raw_str.contains("\n\n");
    let norm = normalize_http_sample(payload, limit);

    let started_http = [
        "get ", "post ", "put ", "head ", "delete ", "options ", "patch ",
    ]
    .iter()
    .any(|m| norm.starts_with(m));

    let mut sqli_hits = 0u32;
    for pat in &cfg.sqli_patterns {
        if !pat.is_empty() && norm.contains(pat.as_str()) {
            sqli_hits += 1;
        }
    }

    let mut xss_hits = 0u32;
    for pat in &cfg.xss_patterns {
        if !pat.is_empty() && norm.contains(pat.as_str()) {
            xss_hits += 1;
        }
    }

    (sqli_hits, xss_hits, started_http, completed_headers)
}

#[allow(dead_code)]
fn inspect_http_l7(payload: &[u8]) -> (u32, u32, bool, bool) {
    inspect_http_l7_with_config(payload, &HttpInspectionConfig::default())
}

#[pyclass(from_py_object)]
#[derive(Clone)]
pub struct Flow {
    pub start_time: f64,
    #[pyo3(get)]
    pub last_seen: f64,
    pub packet_count: u32,
    #[pyo3(get)]
    pub src_ip: String,
    #[pyo3(get)]
    pub dst_ip: String,
    #[pyo3(get)]
    pub proto: u32,
    #[pyo3(get)]
    pub src_port: u32,
    #[pyo3(get)]
    pub dst_port: u32,
    pub bytes_transferred: u64,
    pub fwd_packets: u32,
    pub bwd_packets: u32,
    pub fwd_bytes: u64,
    pub bwd_bytes: u64,
    pub syn_count: u32,
    pub ack_count: u32,
    pub fin_count: u32,
    pub rst_count: u32,
    pub psh_count: u32,
    pub syn_only_count: u32,
    pub min_pkt_len: u32,
    pub max_pkt_len: u32,
    pub iat_count: u32,
    pub iat_mean: f64,
    pub iat_m2: f64,
    pub http_sqli_hits: u32,
    pub http_xss_hits: u32,
    pub http_started: bool,
    pub http_header_complete: bool,
}

#[pymethods]
impl Flow {
    #[new]
    fn new(
        src_ip: String,
        dst_ip: String,
        src_port: u32,
        dst_port: u32,
        proto: u32,
        length: u32,
    ) -> Self {
        Self::new_with_telemetry(PacketTelemetry {
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            proto,
            length,
            tcp_flags: 0,
            payload_sample: &[],
        })
    }

    fn update(&mut self, src_ip: &str, length: u32) {
        self.update_with_telemetry(src_ip, length, 0, &[]);
    }

    pub fn get_features(&self) -> HashMap<String, f64> {
        let mut duration = self.last_seen - self.start_time;
        if duration <= 0.0 || !duration.is_finite() {
            duration = 0.000001; // 1 microsecond resolution
        }
        let iat_cv = if self.iat_count >= 2 && self.iat_mean > 1e-6 {
            let variance = self.iat_m2 / (self.iat_count as f64);
            variance.max(0.0).sqrt() / self.iat_mean
        } else {
            0.0
        };
        let avg_pkt_len = if self.packet_count > 0 {
            (self.bytes_transferred as f64) / (self.packet_count as f64)
        } else {
            0.0
        };
        let incomplete_http = if self.http_started && !self.http_header_complete {
            1.0
        } else {
            0.0
        };

        let mut map = HashMap::new();
        map.insert("Flow Duration".to_string(), duration);
        map.insert("Total Fwd Packets".to_string(), self.fwd_packets as f64);
        map.insert(
            "Total Backward Packets".to_string(),
            self.bwd_packets as f64,
        );
        map.insert(
            "Flow Bytes/s".to_string(),
            (self.bytes_transferred as f64) / duration,
        );
        map.insert(
            "Flow Packets/s".to_string(),
            (self.packet_count as f64) / duration,
        );
        map.insert("Protocol".to_string(), self.proto as f64);
        map.insert("Src Port".to_string(), self.src_port as f64);
        map.insert("Dst Port".to_string(), self.dst_port as f64);
        // Enriched protocol-aware telemetry for v1.0.1
        map.insert("Syn Count".to_string(), self.syn_count as f64);
        map.insert("Ack Count".to_string(), self.ack_count as f64);
        map.insert("Fin Count".to_string(), self.fin_count as f64);
        map.insert("Rst Count".to_string(), self.rst_count as f64);
        map.insert("Syn Only Count".to_string(), self.syn_only_count as f64);
        map.insert("Min Packet Length".to_string(), self.min_pkt_len as f64);
        map.insert("Max Packet Length".to_string(), self.max_pkt_len as f64);
        map.insert("Avg Packet Length".to_string(), avg_pkt_len);
        map.insert("IAT Count".to_string(), self.iat_count as f64);
        map.insert("IAT Mean".to_string(), self.iat_mean);
        map.insert("IAT CV".to_string(), iat_cv);
        map.insert("Http SQLi Score".to_string(), self.http_sqli_hits as f64);
        map.insert("Http XSS Score".to_string(), self.http_xss_hits as f64);
        map.insert("Http Incomplete Headers".to_string(), incomplete_http);
        map
    }
}

impl Flow {
    pub fn new_with_telemetry(pkt: PacketTelemetry<'_>) -> Self {
        Self::new_with_telemetry_cfg(pkt, &HttpInspectionConfig::default())
    }

    pub fn new_with_telemetry_cfg(pkt: PacketTelemetry<'_>, cfg: &HttpInspectionConfig) -> Self {
        let now = now_secs();
        let (sqli, xss, started, complete) = inspect_http_l7_with_config(pkt.payload_sample, cfg);
        let is_syn = (pkt.tcp_flags & TCP_FLAG_SYN) != 0;
        let is_ack = (pkt.tcp_flags & TCP_FLAG_ACK) != 0;

        Flow {
            start_time: now,
            last_seen: now,
            packet_count: 1,
            src_ip: pkt.src_ip,
            dst_ip: pkt.dst_ip,
            proto: pkt.proto,
            src_port: pkt.src_port,
            dst_port: pkt.dst_port,
            bytes_transferred: pkt.length as u64,
            fwd_packets: 1,
            bwd_packets: 0,
            fwd_bytes: pkt.length as u64,
            bwd_bytes: 0,
            syn_count: u32::from(is_syn),
            ack_count: u32::from(is_ack),
            fin_count: u32::from((pkt.tcp_flags & TCP_FLAG_FIN) != 0),
            rst_count: u32::from((pkt.tcp_flags & TCP_FLAG_RST) != 0),
            psh_count: u32::from((pkt.tcp_flags & TCP_FLAG_PSH) != 0),
            syn_only_count: u32::from(is_syn && !is_ack),
            min_pkt_len: pkt.length,
            max_pkt_len: pkt.length,
            iat_count: 0,
            iat_mean: 0.0,
            iat_m2: 0.0,
            http_sqli_hits: sqli,
            http_xss_hits: xss,
            http_started: started,
            http_header_complete: complete,
        }
    }

    pub fn update_with_telemetry(
        &mut self,
        src_ip: &str,
        length: u32,
        tcp_flags: u8,
        payload_sample: &[u8],
    ) {
        self.update_with_telemetry_cfg(
            src_ip,
            length,
            tcp_flags,
            payload_sample,
            &HttpInspectionConfig::default(),
        );
    }

    pub fn update_with_telemetry_cfg(
        &mut self,
        src_ip: &str,
        length: u32,
        tcp_flags: u8,
        payload_sample: &[u8],
        cfg: &HttpInspectionConfig,
    ) {
        let now = now_secs();
        let dt = now - self.last_seen;
        if dt >= 0.0 && dt.is_finite() {
            self.iat_count += 1;
            let n = self.iat_count as f64;
            let delta = dt - self.iat_mean;
            self.iat_mean += delta / n;
            let delta2 = dt - self.iat_mean;
            self.iat_m2 += delta * delta2;
        }
        self.last_seen = now;
        self.packet_count += 1;
        self.bytes_transferred += length as u64;
        self.min_pkt_len = self.min_pkt_len.min(length);
        self.max_pkt_len = self.max_pkt_len.max(length);

        if self.src_ip == src_ip {
            self.fwd_packets += 1;
            self.fwd_bytes += length as u64;
        } else {
            self.bwd_packets += 1;
            self.bwd_bytes += length as u64;
        }

        let is_syn = (tcp_flags & TCP_FLAG_SYN) != 0;
        let is_ack = (tcp_flags & TCP_FLAG_ACK) != 0;
        if is_syn {
            self.syn_count += 1;
        }
        if is_ack {
            self.ack_count += 1;
        }
        if is_syn && !is_ack {
            self.syn_only_count += 1;
        }
        if (tcp_flags & TCP_FLAG_FIN) != 0 {
            self.fin_count += 1;
        }
        if (tcp_flags & TCP_FLAG_RST) != 0 {
            self.rst_count += 1;
        }
        if (tcp_flags & TCP_FLAG_PSH) != 0 {
            self.psh_count += 1;
        }

        let (sqli, xss, started, complete) = inspect_http_l7_with_config(payload_sample, cfg);
        self.http_sqli_hits = self.http_sqli_hits.saturating_add(sqli);
        self.http_xss_hits = self.http_xss_hits.saturating_add(xss);
        if started {
            self.http_started = true;
        }
        if complete {
            self.http_header_complete = true;
        }
    }
}

#[pyclass]
pub struct FlowManager {
    pub active_flows: HashMap<String, Flow>,
    pub flow_timeout: f64,
    pub finished_flows: Vec<Flow>,
    pub max_active_flows: usize,
    pub http_config: HttpInspectionConfig,
    last_sweep_time: f64,
}

#[pymethods]
impl FlowManager {
    #[new]
    #[pyo3(signature = (flow_timeout=5.0))]
    pub fn new(flow_timeout: f64) -> Self {
        let max_active_flows = std::env::var("N3XA_MAX_ACTIVE_FLOWS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_MAX_ACTIVE_FLOWS);

        FlowManager {
            active_flows: HashMap::new(),
            flow_timeout: if flow_timeout.is_finite() && flow_timeout > 0.0 {
                flow_timeout
            } else {
                5.0
            },
            finished_flows: Vec::new(),
            max_active_flows,
            http_config: HttpInspectionConfig::default(),
            last_sweep_time: now_secs(),
        }
    }

    pub fn process_packet(
        &mut self,
        src_ip: String,
        dst_ip: String,
        src_port: u32,
        dst_port: u32,
        proto: u32,
        length: u32,
    ) {
        self.process_packet_telemetry(PacketTelemetry {
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            proto,
            length,
            tcp_flags: 0,
            payload_sample: &[],
        });
    }

    pub fn pop_finished_flows(&mut self) -> Vec<Flow> {
        std::mem::take(&mut self.finished_flows)
    }

    /// Expire inactive flows independently of new incoming packets.
    pub fn prune_expired_flows(&mut self) -> Vec<Flow> {
        let now = now_secs();
        self.expire_stale_internal(now);
        std::mem::take(&mut self.finished_flows)
    }
}

impl FlowManager {
    pub fn set_http_patterns(
        &mut self,
        max_bytes: usize,
        sqli_patterns: Vec<String>,
        xss_patterns: Vec<String>,
    ) {
        self.http_config = HttpInspectionConfig {
            max_bytes: max_bytes.clamp(64, 4096),
            sqli_patterns: sqli_patterns
                .into_iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .take(64)
                .collect(),
            xss_patterns: xss_patterns
                .into_iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .take(64)
                .collect(),
        };
    }

    fn expire_stale_internal(&mut self, now: f64) {
        let mut keys_to_remove = Vec::new();
        for (k, flow) in self.active_flows.iter() {
            if now - flow.last_seen > self.flow_timeout {
                keys_to_remove.push(k.clone());
            }
        }
        for k in keys_to_remove {
            if let Some(flow) = self.active_flows.remove(&k) {
                self.finished_flows.push(flow);
            }
        }
        self.last_sweep_time = now;
    }

    pub fn process_packet_telemetry(&mut self, pkt: PacketTelemetry<'_>) {
        let now = now_secs();

        // Amortized expiration sweep (every 0.5s or when near capacity)
        if (now - self.last_sweep_time) >= 0.5 || self.active_flows.len() >= self.max_active_flows {
            self.expire_stale_internal(now);
        }

        let key = format!(
            "{}-{}-{}-{}-{}",
            pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port, pkt.proto
        );
        let key_rev = format!(
            "{}-{}-{}-{}-{}",
            pkt.dst_ip, pkt.src_ip, pkt.dst_port, pkt.src_port, pkt.proto
        );

        if let Some(flow) = self.active_flows.get_mut(&key) {
            flow.update_with_telemetry_cfg(
                &pkt.src_ip,
                pkt.length,
                pkt.tcp_flags,
                pkt.payload_sample,
                &self.http_config,
            );
        } else if let Some(flow) = self.active_flows.get_mut(&key_rev) {
            flow.update_with_telemetry_cfg(
                &pkt.src_ip,
                pkt.length,
                pkt.tcp_flags,
                pkt.payload_sample,
                &self.http_config,
            );
        } else {
            // Bound active_flows to prevent OOM DoS under SYN/port-scan floods
            if self.active_flows.len() >= self.max_active_flows {
                if let Some(oldest_key) = self
                    .active_flows
                    .iter()
                    .min_by(|a, b| a.1.last_seen.total_cmp(&b.1.last_seen))
                    .map(|(k, _)| k.clone())
                {
                    if let Some(evicted) = self.active_flows.remove(&oldest_key) {
                        self.finished_flows.push(evicted);
                    }
                }
            }
            let new_flow = Flow::new_with_telemetry_cfg(pkt, &self.http_config);
            self.active_flows.insert(key, new_flow);
        }

        // Bound finished_flows buffer if caller hasn't drained it yet
        if self.finished_flows.len() > self.max_active_flows {
            let excess = self.finished_flows.len() - self.max_active_flows;
            self.finished_flows.drain(0..excess);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zero_duration_clamped_to_one_microsecond() {
        let flow = Flow::new(
            "192.168.1.10".to_string(),
            "10.0.0.1".to_string(),
            12345,
            80,
            6,
            64,
        );
        let feats = flow.get_features();
        let dur = feats.get("Flow Duration").copied().unwrap();
        assert!(
            (dur - 0.000001).abs() < 1e-9,
            "Expected 0.000001, got {}",
            dur
        );

        let pps = feats.get("Flow Packets/s").copied().unwrap();
        let bps = feats.get("Flow Bytes/s").copied().unwrap();
        assert!(
            (pps - 1_000_000.0).abs() < 1e-3,
            "Expected 1e6 pkts/s, got {}",
            pps
        );
        assert!(
            (bps - 64_000_000.0).abs() < 1e-3,
            "Expected 64e6 bytes/s, got {}",
            bps
        );
    }

    #[test]
    fn test_sub_second_flow() {
        let mut flow = Flow::new(
            "192.168.1.10".to_string(),
            "10.0.0.1".to_string(),
            12345,
            80,
            6,
            100,
        );
        flow.last_seen = flow.start_time + 0.05;
        flow.packet_count = 10;
        flow.bytes_transferred = 5000;
        flow.fwd_packets = 6;
        flow.bwd_packets = 4;

        let feats = flow.get_features();
        let dur = feats.get("Flow Duration").copied().unwrap();
        assert!((dur - 0.05).abs() < 1e-6);

        let pps = feats.get("Flow Packets/s").copied().unwrap();
        let bps = feats.get("Flow Bytes/s").copied().unwrap();
        assert!((pps - 200.0).abs() < 0.1);
        assert!((bps - 100_000.0).abs() < 1.0);
        assert_eq!(feats.get("Total Fwd Packets").copied().unwrap(), 6.0);
        assert_eq!(feats.get("Total Backward Packets").copied().unwrap(), 4.0);
    }

    #[test]
    fn test_one_second_flow() {
        let mut flow = Flow::new(
            "192.168.1.10".to_string(),
            "10.0.0.1".to_string(),
            12345,
            80,
            6,
            1000,
        );
        flow.last_seen = flow.start_time + 1.0;
        flow.packet_count = 50;
        flow.bytes_transferred = 25000;

        let feats = flow.get_features();
        assert!((feats["Flow Duration"] - 1.0).abs() < 1e-6);
        assert!((feats["Flow Packets/s"] - 50.0).abs() < 1e-2);
        assert!((feats["Flow Bytes/s"] - 25000.0).abs() < 1e-2);
    }

    #[test]
    fn test_multi_second_flow() {
        let mut flow = Flow::new(
            "192.168.1.10".to_string(),
            "10.0.0.1".to_string(),
            12345,
            80,
            6,
            2000,
        );
        flow.last_seen = flow.start_time + 30.0;
        flow.packet_count = 120;
        flow.bytes_transferred = 60000;

        let feats = flow.get_features();
        assert!((feats["Flow Duration"] - 30.0).abs() < 1e-6);
        assert!((feats["Flow Packets/s"] - 4.0).abs() < 1e-2);
        assert!((feats["Flow Bytes/s"] - 2000.0).abs() < 1e-2);
    }

    #[test]
    fn test_long_duration_flow() {
        let mut flow = Flow::new(
            "192.168.1.10".to_string(),
            "10.0.0.1".to_string(),
            12345,
            80,
            6,
            5000,
        );
        flow.last_seen = flow.start_time + 3600.0;
        flow.packet_count = 7200;
        flow.bytes_transferred = 720000;

        let feats = flow.get_features();
        assert!((feats["Flow Duration"] - 3600.0).abs() < 1e-6);
        assert!((feats["Flow Packets/s"] - 2.0).abs() < 1e-2);
        assert!((feats["Flow Bytes/s"] - 200.0).abs() < 1e-2);
    }

    #[test]
    fn test_negative_duration_handling() {
        let mut flow = Flow::new(
            "192.168.1.10".to_string(),
            "10.0.0.1".to_string(),
            12345,
            80,
            6,
            64,
        );
        flow.last_seen = flow.start_time - 10.0;
        let feats = flow.get_features();
        assert!((feats["Flow Duration"] - 0.000001).abs() < 1e-6);
    }

    #[test]
    fn test_http_l7_sqli_xss_and_slowloris_telemetry() {
        let sqli_pkt =
            b"GET /login?user=admin%27%20UNION%20SELECT%201-- HTTP/1.1\r\nHost: x\r\n\r\n";
        let f1 = Flow::new_with_telemetry(PacketTelemetry {
            src_ip: "203.0.113.150".into(),
            dst_ip: "192.168.1.10".into(),
            src_port: 50000,
            dst_port: 80,
            proto: 6,
            length: 150,
            tcp_flags: TCP_FLAG_ACK | TCP_FLAG_PSH,
            payload_sample: sqli_pkt,
        });
        assert!(f1.get_features()["Http SQLi Score"] >= 1.0);
        assert_eq!(f1.get_features()["Http Incomplete Headers"], 0.0);

        let xss_pkt =
            b"GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\r\nHost: x\r\n\r\n";
        let f2 = Flow::new_with_telemetry(PacketTelemetry {
            src_ip: "203.0.113.155".into(),
            dst_ip: "192.168.1.10".into(),
            src_port: 50001,
            dst_port: 80,
            proto: 6,
            length: 140,
            tcp_flags: TCP_FLAG_ACK | TCP_FLAG_PSH,
            payload_sample: xss_pkt,
        });
        assert!(f2.get_features()["Http XSS Score"] >= 1.0);

        let slowloris_pkt = b"GET /index.html HTTP/1.1\r\nHost: target\r\nX-a: b\r\n";
        let f3 = Flow::new_with_telemetry(PacketTelemetry {
            src_ip: "203.0.113.111".into(),
            dst_ip: "192.168.1.10".into(),
            src_port: 50002,
            dst_port: 80,
            proto: 6,
            length: 90,
            tcp_flags: TCP_FLAG_ACK | TCP_FLAG_PSH,
            payload_sample: slowloris_pkt,
        });
        assert_eq!(f3.get_features()["Http Incomplete Headers"], 1.0);
    }

    #[test]
    fn test_flow_manager_capacity_bounding() {
        let mut fm = FlowManager::new(60.0);
        fm.max_active_flows = 10;
        for i in 0..25 {
            fm.process_packet(
                format!("198.51.100.{}", i),
                "192.168.1.10".into(),
                10000 + i as u32,
                80,
                6,
                64,
            );
        }
        assert!(
            fm.active_flows.len() <= 10,
            "Active flows must be strictly bounded"
        );
    }

    #[test]
    fn test_custom_http_patterns_from_ruleset() {
        let mut fm = FlowManager::new(60.0);
        fm.set_http_patterns(
            256,
            vec!["custom_sqli_probe".to_string()],
            vec!["custom_xss_tag".to_string()],
        );
        fm.process_packet_telemetry(PacketTelemetry {
            src_ip: "203.0.113.5".into(),
            dst_ip: "192.168.1.10".into(),
            src_port: 50500,
            dst_port: 80,
            proto: 6,
            length: 120,
            tcp_flags: TCP_FLAG_ACK,
            payload_sample: b"GET /?a=CUSTOM_SQLI_PROBE HTTP/1.1\r\nHost: x\r\n\r\n",
        });
        let f = fm.active_flows.values().next().unwrap();
        assert!(f.get_features()["Http SQLi Score"] >= 1.0);
    }
}
