use pyo3::prelude::*;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::IpAddr;
use std::process::Command;

/// Check whether an IP address belongs to protected infrastructure that N3XA
/// must never isolate (loopback, gateway, DNS, broadcast, local interfaces, or
/// explicitly configured protected infrastructure).
pub fn is_protected_infrastructure(ip_str: &str) -> bool {
    let trimmed = ip_str.trim();
    let ip: IpAddr = match trimmed.parse() {
        Ok(addr) => addr,
        Err(_) => return true, // Reject/protect malformed or non-IP strings from firewall operations
    };

    // 1. Loopback (127.0.0.0/8, ::1), unspecified (0.0.0.0, ::), multicast
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }

    // 2. User/administrator explicitly configured protected infrastructure list
    if let Ok(custom_protected) = std::env::var("N3XA_PROTECTED_IPS") {
        for protected_entry in custom_protected.split(',') {
            let protected_trimmed = protected_entry.trim();
            if !protected_trimmed.is_empty() {
                if let Ok(prot_ip) = protected_trimmed.parse::<IpAddr>() {
                    if prot_ip == ip {
                        return true;
                    }
                }
            }
        }
    }

    // 3. Dynamically discover primary active local machine interface IP
    if let Ok(socket) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if socket.connect("8.8.8.8:80").is_ok() {
            if let Ok(local_addr) = socket.local_addr() {
                if local_addr.ip() == ip {
                    return true;
                }
            }
        }
    }

    // 4. Protocol-specific infrastructure protection
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            // Broadcast address
            if v4.is_broadcast() || octets == [255, 255, 255, 255] {
                return true;
            }
            // Standard public DNS resolvers
            match octets {
                [8, 8, 8, 8]
                | [8, 8, 4, 4]
                | [1, 1, 1, 1]
                | [1, 0, 0, 1]
                | [9, 9, 9, 9]
                | [149, 112, 112, 112]
                | [208, 67, 222, 222]
                | [208, 67, 220, 220] => {
                    return true;
                }
                _ => {}
            }
            // Protect standard default gateway / router addresses on private subnets (.1 or .254)
            if (octets[0] == 10
                || (octets[0] == 172 && (16..=31).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 168))
                && (octets[3] == 1 || octets[3] == 254)
            {
                return true;
            }
        }
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            // Cloudflare / Google public DNS IPv6
            if segments == [0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111]
                || segments == [0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001]
                || segments == [0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888]
                || segments == [0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8844]
            {
                return true;
            }
        }
    }

    false
}

#[pyclass]
pub struct BioIsolation {
    blocklist_path: String,
}

#[pymethods]
impl BioIsolation {
    #[new]
    pub fn new(path: String) -> Self {
        BioIsolation { blocklist_path: path }
    }

    pub fn isolate(&self, ip: &str, score: f64) -> PyResult<bool> {
        let trimmed = ip.trim();

        // Strict IP address validation
        let parsed_ip: IpAddr = match trimmed.parse() {
            Ok(addr) => addr,
            Err(_) => {
                eprintln!("[⚠️] BioIsolation: Invalid IP address format rejected: '{}'", ip);
                return Ok(false);
            }
        };

        // Infrastructure protection: prevent accidental isolation of core network services
        if is_protected_infrastructure(trimmed) {
            println!(
                "[🛡️] BioIsolation: Refusing to isolate protected infrastructure IP: {}",
                trimmed
            );
            return Ok(false);
        }

        let valid_ip_str = parsed_ip.to_string();

        // Log block request details to local file
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.blocklist_path)?;
        writeln!(file, "{{\"ip\": \"{}\", \"score\": {}}}", valid_ip_str, score)?;

        // Execute actual Windows Firewall block rule via netsh command-line
        let rule_name = format!("N3XA Block {}", valid_ip_str);
        let status = Command::new("netsh")
            .args(&[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={}", rule_name),
                "dir=in",
                "action=block",
                &format!("remoteip={}", valid_ip_str),
            ])
            .status();

        match status {
            Ok(s) if s.success() => {
                println!("[🔒] Windows Firewall: Successfully blocked IP {}", valid_ip_str);
            }
            _ => {
                println!(
                    "[⚠️] Windows Firewall: Failed to add block rule for IP {} (requires Administrator privileges)",
                    valid_ip_str
                );
            }
        }

        Ok(true)
    }
}

/// Standalone function to remove firewall rules for an IP
pub fn remove_firewall_rule(ip: &str) {
    let trimmed = ip.trim();

    // Strict IP validation before executing firewall command
    let parsed_ip: IpAddr = match trimmed.parse() {
        Ok(addr) => addr,
        Err(_) => {
            eprintln!(
                "[⚠️] BioIsolation: Invalid IP address format rejected for removal: '{}'",
                ip
            );
            return;
        }
    };

    let valid_ip_str = parsed_ip.to_string();
    let rule_name = format!("N3XA Block {}", valid_ip_str);
    let status = Command::new("netsh")
        .args(&[
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={}", rule_name),
            &format!("remoteip={}", valid_ip_str),
        ])
        .status();

    match status {
        Ok(s) if s.success() => {
            println!(
                "[🔓] Windows Firewall: Successfully removed block rule for IP {}",
                valid_ip_str
            );
        }
        _ => {
            println!(
                "[⚠️] Windows Firewall: Failed to remove block rule for IP {} (requires Administrator privileges)",
                valid_ip_str
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_protected_loopback_and_special_sec12() {
        assert!(is_protected_infrastructure("127.0.0.1"));
        assert!(is_protected_infrastructure("127.0.0.53"));
        assert!(is_protected_infrastructure("::1"));
        assert!(is_protected_infrastructure("0.0.0.0"));
        assert!(is_protected_infrastructure("::"));
        assert!(is_protected_infrastructure("255.255.255.255"));
    }

    #[test]
    fn test_protected_dns_resolvers_sec12() {
        assert!(is_protected_infrastructure("8.8.8.8"));
        assert!(is_protected_infrastructure("8.8.4.4"));
        assert!(is_protected_infrastructure("1.1.1.1"));
        assert!(is_protected_infrastructure("1.0.0.1"));
        assert!(is_protected_infrastructure("9.9.9.9"));
        assert!(is_protected_infrastructure("2606:4700:4700::1111"));
        assert!(is_protected_infrastructure("2001:4860:4860::8888"));
    }

    #[test]
    fn test_protected_gateways_sec12() {
        assert!(is_protected_infrastructure("192.168.1.1"));
        assert!(is_protected_infrastructure("192.168.0.1"));
        assert!(is_protected_infrastructure("192.168.1.254"));
        assert!(is_protected_infrastructure("10.0.0.1"));
        assert!(is_protected_infrastructure("172.16.0.1"));
    }

    #[test]
    fn test_protected_custom_env_sec12() {
        std::env::set_var("N3XA_PROTECTED_IPS", "198.51.100.99, 203.0.113.77");
        assert!(is_protected_infrastructure("198.51.100.99"));
        assert!(is_protected_infrastructure("203.0.113.77"));
        std::env::remove_var("N3XA_PROTECTED_IPS");
    }

    #[test]
    fn test_malformed_and_injection_strings_rejected_sec15() {
        assert!(is_protected_infrastructure("not-an-ip"));
        assert!(is_protected_infrastructure("127.0.0.1; whoami"));
        assert!(is_protected_infrastructure(""));
        assert!(is_protected_infrastructure("   "));
        assert!(is_protected_infrastructure("999.999.999.999"));
    }

    #[test]
    fn test_legitimate_attacker_ips_allowed_for_isolation() {
        // External untrusted IP addresses must NOT be protected
        assert!(!is_protected_infrastructure("45.33.32.156"));
        assert!(!is_protected_infrastructure("185.220.101.5"));
        assert!(!is_protected_infrastructure("198.51.100.42"));
        // Standard non-gateway host on private network
        assert!(!is_protected_infrastructure("192.168.1.105"));
    }

    #[test]
    fn test_bio_isolation_isolate_protects_infrastructure() {
        let temp_dir = std::env::temp_dir();
        let log_path = temp_dir.join("test_bio_isolation.log");
        let bio = BioIsolation::new(log_path.to_str().unwrap().to_string());

        // Attempting to isolate gateway or loopback must return Ok(false) and not block
        let result_loopback = bio.isolate("127.0.0.1", 0.99).unwrap();
        assert!(!result_loopback, "Loopback must not be isolated");

        let result_gateway = bio.isolate("192.168.1.1", 0.99).unwrap();
        assert!(!result_gateway, "Gateway must not be isolated");

        let result_malformed = bio.isolate("invalid-ip-string", 0.99).unwrap();
        assert!(!result_malformed, "Malformed IP must not be isolated");

        let _ = std::fs::remove_file(log_path);
    }
}
