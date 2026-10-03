use pyo3::prelude::*;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

#[pyclass]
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
    pub bytes_transferred: u32,
    pub fwd_packets: u32,
    pub bwd_packets: u32,
}

#[pymethods]
impl Flow {
    #[new]
    fn new(src_ip: String, dst_ip: String, src_port: u32, dst_port: u32, proto: u32, length: u32) -> Self {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64();
        Flow {
            start_time: now,
            last_seen: now,
            packet_count: 1,
            src_ip,
            dst_ip,
            proto,
            src_port,
            dst_port,
            bytes_transferred: length,
            fwd_packets: 1,
            bwd_packets: 0,
        }
    }

    fn update(&mut self, src_ip: &str, length: u32) {
        self.last_seen = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64();
        self.packet_count += 1;
        self.bytes_transferred += length;
        if self.src_ip == src_ip {
            self.fwd_packets += 1;
        } else {
            self.bwd_packets += 1;
        }
    }

    pub fn get_features(&self) -> HashMap<String, f64> {
        let mut duration = self.last_seen - self.start_time;
        if duration <= 0.0 {
            duration = 0.000001; // 1 microsecond resolution (matches CICFlowMeter minimum flow duration)
        }
        let mut map = HashMap::new();
        map.insert("Flow Duration".to_string(), duration);
        map.insert("Total Fwd Packets".to_string(), self.fwd_packets as f64);
        map.insert("Total Backward Packets".to_string(), self.bwd_packets as f64);
        map.insert("Flow Bytes/s".to_string(), (self.bytes_transferred as f64) / duration);
        map.insert("Flow Packets/s".to_string(), (self.packet_count as f64) / duration);
        map.insert("Protocol".to_string(), self.proto as f64);
        map.insert("Src Port".to_string(), self.src_port as f64);
        map.insert("Dst Port".to_string(), self.dst_port as f64);
        map
    }
}

#[pyclass]
pub struct FlowManager {
    pub active_flows: HashMap<String, Flow>,
    pub flow_timeout: f64,
    pub finished_flows: Vec<Flow>,
}

#[pymethods]
impl FlowManager {
    #[new]
    #[pyo3(signature = (flow_timeout=2.0))]
    pub fn new(flow_timeout: f64) -> Self {
        FlowManager {
            active_flows: HashMap::new(),
            flow_timeout,
            finished_flows: Vec::new(),
        }
    }

    pub fn process_packet(&mut self, src_ip: String, dst_ip: String, src_port: u32, dst_port: u32, proto: u32, length: u32) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64();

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

        let key = format!("{}-{}-{}-{}-{}", src_ip, dst_ip, src_port, dst_port, proto);
        let key_rev = format!("{}-{}-{}-{}-{}", dst_ip, src_ip, dst_port, src_port, proto);

        if self.active_flows.contains_key(&key) {
            self.active_flows.get_mut(&key).unwrap().update(&src_ip, length);
        } else if self.active_flows.contains_key(&key_rev) {
             self.active_flows.get_mut(&key_rev).unwrap().update(&src_ip, length);
        } else {
            let new_flow = Flow::new(src_ip.clone(), dst_ip, src_port, dst_port, proto, length);
            self.active_flows.insert(key, new_flow);
        }
    }

    pub fn pop_finished_flows(&mut self) -> Vec<Flow> {
        std::mem::take(&mut self.finished_flows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zero_duration_clamped_to_one_microsecond() {
        let flow = Flow::new("192.168.1.10".to_string(), "10.0.0.1".to_string(), 12345, 80, 6, 64);
        let feats = flow.get_features();
        let dur = feats.get("Flow Duration").copied().unwrap();
        // Zero duration (single packet) must clamp to 1 microsecond in seconds (0.000001)
        assert!((dur - 0.000001).abs() < 1e-9, "Expected 0.000001, got {}", dur);

        let pps = feats.get("Flow Packets/s").copied().unwrap();
        let bps = feats.get("Flow Bytes/s").copied().unwrap();
        assert!((pps - 1_000_000.0).abs() < 1e-3, "Expected 1e6 pkts/s, got {}", pps);
        assert!((bps - 64_000_000.0).abs() < 1e-3, "Expected 64e6 bytes/s, got {}", bps);
    }

    #[test]
    fn test_sub_second_flow() {
        let mut flow = Flow::new("192.168.1.10".to_string(), "10.0.0.1".to_string(), 12345, 80, 6, 100);
        flow.last_seen = flow.start_time + 0.05; // 50 milliseconds
        flow.packet_count = 10;
        flow.bytes_transferred = 5000;
        flow.fwd_packets = 6;
        flow.bwd_packets = 4;

        let feats = flow.get_features();
        let dur = feats.get("Flow Duration").copied().unwrap();
        assert!((dur - 0.05).abs() < 1e-6, "Expected 0.05, got {}", dur);

        let pps = feats.get("Flow Packets/s").copied().unwrap();
        let bps = feats.get("Flow Bytes/s").copied().unwrap();
        assert!((pps - 200.0).abs() < 0.1, "Expected 200 pkts/s, got {}", pps);
        assert!((bps - 100_000.0).abs() < 1.0, "Expected 100000 bytes/s, got {}", bps);
        assert_eq!(feats.get("Total Fwd Packets").copied().unwrap(), 6.0);
        assert_eq!(feats.get("Total Backward Packets").copied().unwrap(), 4.0);
    }

    #[test]
    fn test_one_second_flow() {
        let mut flow = Flow::new("192.168.1.10".to_string(), "10.0.0.1".to_string(), 12345, 80, 6, 1000);
        flow.last_seen = flow.start_time + 1.0; // 1.0 second
        flow.packet_count = 50;
        flow.bytes_transferred = 25000;

        let feats = flow.get_features();
        let dur = feats.get("Flow Duration").copied().unwrap();
        assert!((dur - 1.0).abs() < 1e-6, "Expected 1.0, got {}", dur);

        let pps = feats.get("Flow Packets/s").copied().unwrap();
        let bps = feats.get("Flow Bytes/s").copied().unwrap();
        assert!((pps - 50.0).abs() < 1e-2);
        assert!((bps - 25000.0).abs() < 1e-2);
    }

    #[test]
    fn test_multi_second_flow() {
        let mut flow = Flow::new("192.168.1.10".to_string(), "10.0.0.1".to_string(), 12345, 80, 6, 2000);
        flow.last_seen = flow.start_time + 30.0; // 30.0 seconds
        flow.packet_count = 120;
        flow.bytes_transferred = 60000;

        let feats = flow.get_features();
        let dur = feats.get("Flow Duration").copied().unwrap();
        assert!((dur - 30.0).abs() < 1e-6);

        let pps = feats.get("Flow Packets/s").copied().unwrap();
        let bps = feats.get("Flow Bytes/s").copied().unwrap();
        assert!((pps - 4.0).abs() < 1e-2);
        assert!((bps - 2000.0).abs() < 1e-2);
    }

    #[test]
    fn test_long_duration_flow() {
        let mut flow = Flow::new("192.168.1.10".to_string(), "10.0.0.1".to_string(), 12345, 80, 6, 5000);
        flow.last_seen = flow.start_time + 3600.0; // 1 hour flow
        flow.packet_count = 7200;
        flow.bytes_transferred = 720000;

        let feats = flow.get_features();
        let dur = feats.get("Flow Duration").copied().unwrap();
        assert!((dur - 3600.0).abs() < 1e-6);

        let pps = feats.get("Flow Packets/s").copied().unwrap();
        let bps = feats.get("Flow Bytes/s").copied().unwrap();
        assert!((pps - 2.0).abs() < 1e-2);
        assert!((bps - 200.0).abs() < 1e-2);
    }

    #[test]
    fn test_negative_duration_handling() {
        let mut flow = Flow::new("192.168.1.10".to_string(), "10.0.0.1".to_string(), 12345, 80, 6, 64);
        flow.last_seen = flow.start_time - 10.0; // Clock skew/drift backwards
        let feats = flow.get_features();
        let dur = feats.get("Flow Duration").copied().unwrap();
        assert!((dur - 0.000001).abs() < 1e-6, "Expected clamp to 0.000001 on negative duration");
    }
}
