use pyo3::prelude::*;
use std::net::Ipv4Addr;

#[pyclass]
pub struct ZtaScorer {
}

#[pymethods]
impl ZtaScorer {
    #[new]
    pub fn new() -> Self {
        ZtaScorer {}
    }

    pub fn score_identity(&self, src_ip: &str, dst_port: u32) -> f64 {
        // Local loopback is trusted
        if src_ip == "127.0.0.1" || src_ip == "::1" || src_ip == "0.0.0.0" {
            return 0.05;
        }

        let mut risk: f64 = 0.5;

        // Subnet trust categorization
        let is_internal = src_ip.starts_with("192.168.")
            || src_ip.starts_with("10.")
            || src_ip.starts_with("172.16.")
            || src_ip.starts_with("172.17.")
            || src_ip.starts_with("172.18.")
            || src_ip.starts_with("172.19.")
            || src_ip.starts_with("172.20.")
            || src_ip.starts_with("172.21.")
            || src_ip.starts_with("172.22.")
            || src_ip.starts_with("172.23.")
            || src_ip.starts_with("172.24.")
            || src_ip.starts_with("172.25.")
            || src_ip.starts_with("172.26.")
            || src_ip.starts_with("172.27.")
            || src_ip.starts_with("172.28.")
            || src_ip.starts_with("172.29.")
            || src_ip.starts_with("172.30.")
            || src_ip.starts_with("172.31.");

        if is_internal {
            risk = 0.15; // Low baseline for internal devices
        } else {
            risk = 0.60; // Higher baseline for external devices
        }

        // Port risk profiling (Well-known vulnerable ports vs standard web ports)
        match dst_port {
            // Highly critical administrative ports (unauthorized access = critical risk)
            445 | 139 => risk += 0.80,  // SMB (WannaCry, EternalBlue exploit target)
            3389 => risk += 0.70,       // RDP (Brute force & BlueKeep vulnerabilities)
            23 | 21 => risk += 0.65,     // Telnet / FTP (Plaintext credentials risk)
            22 => risk += 0.40,          // SSH (Needs credential vetting)

            // Standard web traffic ports
            80 | 443 | 8080 => risk -= 0.05, // Whitelisted standard web ports

            // Ephemeral / Dynamic ports
            p if p > 49152 => risk += 0.10,
            _ => risk += 0.20,
        }

        risk.clamp(0.0, 1.0)
    }
}
