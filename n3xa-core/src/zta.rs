use pyo3::prelude::*;
use std::net::IpAddr;

#[pyclass]
pub struct ZtaScorer {}

#[pymethods]
impl ZtaScorer {
    #[new]
    pub fn new() -> Self {
        ZtaScorer {}
    }

    pub fn score_identity(&self, src_ip: &str, dst_port: u32) -> f64 {
        let trimmed = src_ip.trim();
        let parsed = match trimmed.parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(_) => return 0.90, // Malformed source identity is high risk
        };

        if parsed.is_loopback() || parsed.is_unspecified() {
            return 0.05;
        }

        let is_internal = match parsed {
            IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
            IpAddr::V6(v6) => {
                let seg0 = v6.segments()[0];
                // ULA (fc00::/7) or link-local unicast (fe80::/10)
                (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
            }
        };

        let mut risk: f64 = if is_internal { 0.15 } else { 0.60 };

        // Port risk profiling (well-known administrative ports vs standard web ports)
        match dst_port {
            445 | 139 => risk += 0.80, // SMB (WannaCry, EternalBlue)
            3389 => risk += 0.70,      // RDP (Brute force & BlueKeep)
            23 | 21 => risk += 0.65,   // Telnet / FTP
            22 => risk += 0.40,        // SSH
            80 | 443 | 8080 => risk -= 0.05,
            p if p > 49152 => risk += 0.10,
            _ => risk += 0.20,
        }

        risk.clamp(0.0, 1.0)
    }
}

impl Default for ZtaScorer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zta_loopback_and_internal_ipv4_ipv6() {
        let zta = ZtaScorer::new();
        assert_eq!(zta.score_identity("127.0.0.1", 80), 0.05);
        assert_eq!(zta.score_identity("::1", 443), 0.05);
        assert!((zta.score_identity("192.168.1.105", 443) - 0.10).abs() < 1e-6);
        assert!((zta.score_identity("fd00::1", 443) - 0.10).abs() < 1e-6);
        assert!((zta.score_identity("203.0.113.50", 443) - 0.55).abs() < 1e-6);
        assert!((zta.score_identity("203.0.113.50", 445) - 1.0).abs() < 1e-6);
    }
}
