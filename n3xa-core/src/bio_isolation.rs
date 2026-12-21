use pyo3::prelude::*;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::IpAddr;
use std::process::Command;
use std::sync::{Mutex, OnceLock};

static LOCAL_INTERFACE_IP: OnceLock<Option<IpAddr>> = OnceLock::new();
static BLOCKLIST_DISK_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
const MAX_PERSISTED_BLOCKLIST_ENTRIES: usize = 10_000;

fn detect_primary_local_ip() -> Option<IpAddr> {
    *LOCAL_INTERFACE_IP.get_or_init(|| {
        if let Ok(socket) = std::net::UdpSocket::bind("0.0.0.0:0") {
            if socket.connect("8.8.8.8:80").is_ok() {
                if let Ok(local_addr) = socket.local_addr() {
                    return Some(local_addr.ip());
                }
            }
        }
        None
    })
}

/// Check whether an IP address belongs to protected infrastructure that N3XA
/// must never isolate (loopback, gateway, DNS, broadcast, link-local, local
/// interfaces, or explicitly configured protected infrastructure).
pub fn is_protected_infrastructure(ip_str: &str) -> bool {
    let trimmed = ip_str.trim();
    let ip: IpAddr = match trimmed.parse() {
        Ok(addr) => addr,
        Err(_) => return true, // Reject/protect malformed or non-IP strings from firewall operations
    };

    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }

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

    if let Some(local_ip) = detect_primary_local_ip() {
        if local_ip == ip {
            return true;
        }
    }

    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            if v4.is_broadcast() || v4.is_link_local() || octets == [255, 255, 255, 255] {
                return true;
            }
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
            // Link-local fe80::/10
            if (segments[0] & 0xffc0) == 0xfe80 {
                return true;
            }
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

#[cfg(target_os = "linux")]
fn apply_linux_firewall_block(ip: IpAddr) -> bool {
    let ip_str = ip.to_string();
    // 1. Prefer nftables (atomic, idempotent set-based blocking)
    if let Ok(out) = Command::new("nft").arg("--version").output() {
        if out.status.success() {
            let _ = Command::new("nft")
                .args(["add", "table", "inet", "n3xa"])
                .status();
            let _ = Command::new("nft")
                .args([
                    "add",
                    "chain",
                    "inet",
                    "n3xa",
                    "input",
                    "{ type filter hook input priority 0 ; policy accept ; }",
                ])
                .status();
            let (set_name, set_type, family_field) = match ip {
                IpAddr::V4(_) => ("blocklist_v4", "ipv4_addr", "ip"),
                IpAddr::V6(_) => ("blocklist_v6", "ipv6_addr", "ip6"),
            };
            let mut set_flags = String::new();
            if let Some(ttl_secs) = std::env::var("N3XA_BLOCKLIST_TTL_SECS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|&t| t > 0)
            {
                set_flags = format!(" flags timeout ; timeout {}s ;", ttl_secs);
            }
            let _ = Command::new("nft")
                .args([
                    "add",
                    "set",
                    "inet",
                    "n3xa",
                    set_name,
                    &format!("{{ type {} ;{} }}", set_type, set_flags),
                ])
                .status();
            let _ = Command::new("nft")
                .args([
                    "add",
                    "rule",
                    "inet",
                    "n3xa",
                    "input",
                    family_field,
                    "saddr",
                    &format!("@{}", set_name),
                    "drop",
                ])
                .status();
            if let Ok(st) = Command::new("nft")
                .args([
                    "add",
                    "element",
                    "inet",
                    "n3xa",
                    set_name,
                    &format!("{{ {} }}", ip_str),
                ])
                .status()
            {
                if st.success() {
                    println!(
                        "[🔒] nftables: Blocked IP {} in inet n3xa/{}",
                        ip_str, set_name
                    );
                    return true;
                }
            }
        }
    }

    // 2. Fallback to iptables / ip6tables
    let bin = match ip {
        IpAddr::V4(_) => "iptables",
        IpAddr::V6(_) => "ip6tables",
    };
    let exists = Command::new(bin)
        .args(["-C", "INPUT", "-s", &ip_str, "-j", "DROP"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if exists {
        return true;
    }
    match Command::new(bin)
        .args(["-I", "INPUT", "1", "-s", &ip_str, "-j", "DROP"])
        .status()
    {
        Ok(s) if s.success() => {
            println!("[🔒] {}: Blocked IP {}", bin, ip_str);
            true
        }
        _ => {
            eprintln!(
                "[⚠️] Linux Firewall: Failed to block IP {} via nft/iptables (requires root or CAP_NET_ADMIN).",
                ip_str
            );
            false
        }
    }
}

#[cfg(target_os = "linux")]
fn remove_linux_firewall_block(ip: IpAddr) -> bool {
    let ip_str = ip.to_string();
    let set_name = match ip {
        IpAddr::V4(_) => "blocklist_v4",
        IpAddr::V6(_) => "blocklist_v6",
    };
    if let Ok(st) = Command::new("nft")
        .args([
            "delete",
            "element",
            "inet",
            "n3xa",
            set_name,
            &format!("{{ {} }}", ip_str),
        ])
        .status()
    {
        if st.success() {
            println!("[🔓] nftables: Removed block for IP {}", ip_str);
            return true;
        }
    }

    let bin = match ip {
        IpAddr::V4(_) => "iptables",
        IpAddr::V6(_) => "ip6tables",
    };
    match Command::new(bin)
        .args(["-D", "INPUT", "-s", &ip_str, "-j", "DROP"])
        .status()
    {
        Ok(s) if s.success() => {
            println!("[🔓] {}: Removed block rule for IP {}", bin, ip_str);
            true
        }
        _ => {
            eprintln!(
                "[⚠️] Linux Firewall: Failed to remove block rule for IP {} (requires root or CAP_NET_ADMIN).",
                ip_str
            );
            false
        }
    }
}

#[cfg(target_os = "windows")]
fn apply_windows_firewall_block(valid_ip_str: &str) -> bool {
    let rule_name = format!("N3XA Block {}", valid_ip_str);
    match Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={}", rule_name),
            "dir=in",
            "action=block",
            &format!("remoteip={}", valid_ip_str),
        ])
        .status()
    {
        Ok(s) if s.success() => {
            println!(
                "[🔒] Windows Firewall: Successfully blocked IP {}",
                valid_ip_str
            );
            true
        }
        _ => {
            eprintln!(
                "[⚠️] Windows Firewall: Failed to add block rule for IP {} (requires Administrator privileges).",
                valid_ip_str
            );
            false
        }
    }
}

#[cfg(target_os = "windows")]
fn remove_windows_firewall_block(valid_ip_str: &str) -> bool {
    let rule_name = format!("N3XA Block {}", valid_ip_str);
    match Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={}", rule_name),
            &format!("remoteip={}", valid_ip_str),
        ])
        .status()
    {
        Ok(s) if s.success() => {
            println!(
                "[🔓] Windows Firewall: Successfully removed block rule for IP {}",
                valid_ip_str
            );
            true
        }
        _ => {
            eprintln!(
                "[⚠️] Windows Firewall: Failed to remove block rule for IP {} (requires Administrator privileges).",
                valid_ip_str
            );
            false
        }
    }
}

#[pyclass]
pub struct BioIsolation {
    blocklist_path: String,
}

#[pymethods]
impl BioIsolation {
    #[new]
    pub fn new(path: String) -> Self {
        BioIsolation {
            blocklist_path: path,
        }
    }

    pub fn isolate(&self, ip: &str, score: f64) -> PyResult<bool> {
        let trimmed = ip.trim();

        let parsed_ip: IpAddr = match trimmed.parse() {
            Ok(addr) => addr,
            Err(_) => {
                eprintln!(
                    "[⚠️] BioIsolation: Invalid IP address format rejected: '{}'",
                    ip
                );
                return Ok(false);
            }
        };

        if is_protected_infrastructure(trimmed) {
            println!(
                "[🛡️] BioIsolation: Refusing to isolate protected infrastructure IP: {}",
                trimmed
            );
            return Ok(false);
        }

        let valid_ip_str = parsed_ip.to_string();

        let dry_run = std::env::var("N3XA_DRY_RUN_FIREWALL")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);

        let applied = if dry_run {
            true
        } else {
            #[cfg(target_os = "linux")]
            {
                apply_linux_firewall_block(parsed_ip)
            }
            #[cfg(target_os = "windows")]
            {
                apply_windows_firewall_block(&valid_ip_str)
            }
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            {
                eprintln!(
                    "[⚠️] BioIsolation: Host firewall isolation unsupported on this OS for IP {}",
                    valid_ip_str
                );
                false
            }
        };

        if applied {
            let lock = BLOCKLIST_DISK_LOCK.get_or_init(|| Mutex::new(()));
            let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut lines: Vec<String> =
                if let Ok(existing) = std::fs::read_to_string(&self.blocklist_path) {
                    existing
                        .lines()
                        .map(|l| l.trim().to_string())
                        .filter(|l| !l.is_empty())
                        .collect()
                } else {
                    Vec::new()
                };
            lines.push(format!(
                "{{\"ip\": \"{}\", \"score\": {:.4}}}",
                valid_ip_str, score
            ));
            if lines.len() > MAX_PERSISTED_BLOCKLIST_ENTRIES {
                let excess = lines.len() - MAX_PERSISTED_BLOCKLIST_ENTRIES;
                lines.drain(0..excess);
            }
            let tmp_path = format!("{}.tmp.{}", self.blocklist_path, std::process::id());
            if let Ok(mut file) = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)
            {
                let body = lines.join("\n") + "\n";
                if file.write_all(body.as_bytes()).is_ok() && file.sync_all().is_ok() {
                    drop(file);
                    let _ = std::fs::rename(&tmp_path, &self.blocklist_path);
                } else {
                    let _ = std::fs::remove_file(&tmp_path);
                }
            }
        }

        Ok(applied)
    }
}

/// Standalone function to remove firewall rules for an IP.
pub fn remove_firewall_rule(ip: &str) -> bool {
    let trimmed = ip.trim();
    let parsed_ip: IpAddr = match trimmed.parse() {
        Ok(addr) => addr,
        Err(_) => {
            eprintln!(
                "[⚠️] BioIsolation: Invalid IP address format rejected for removal: '{}'",
                ip
            );
            return false;
        }
    };

    #[cfg(target_os = "linux")]
    {
        remove_linux_firewall_block(parsed_ip)
    }
    #[cfg(target_os = "windows")]
    {
        remove_windows_firewall_block(&parsed_ip.to_string())
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = parsed_ip;
        false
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
        assert!(is_protected_infrastructure("169.254.169.254"));
        assert!(is_protected_infrastructure("fe80::1"));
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
        assert!(!is_protected_infrastructure("45.33.32.156"));
        assert!(!is_protected_infrastructure("185.220.101.5"));
        assert!(!is_protected_infrastructure("198.51.100.42"));
        assert!(!is_protected_infrastructure("192.168.1.105"));
    }

    #[test]
    fn test_bio_isolation_isolate_protects_infrastructure() {
        let dir = format!("target/test_bio_iso_{}", std::process::id());
        let _ = std::fs::remove_dir_all(&dir);
        crate::security_acl::ensure_secure_dir(std::path::Path::new(&dir)).unwrap();
        let log_path = std::path::Path::new(&dir).join("test_bio_isolation.log");
        let bio = BioIsolation::new(log_path.to_str().unwrap().to_string());

        assert!(!bio.isolate("127.0.0.1", 0.99).unwrap());
        assert!(!bio.isolate("192.168.1.1", 0.99).unwrap());
        assert!(!bio.isolate("invalid-ip-string", 0.99).unwrap());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
