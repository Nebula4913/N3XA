use crate::flow::FlowManager;
use pcap::{Capture, Device};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::thread;

pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_PSH: u8 = 0x08;
pub const TCP_FLAG_ACK: u8 = 0x10;

const MAX_PAYLOAD_SAMPLE_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPacket {
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u32,
    pub dst_port: u32,
    pub proto: u32,
    pub length: u32,
    pub tcp_flags: u8,
    pub payload_sample: Vec<u8>,
}

fn is_loopback_device(d: &Device) -> bool {
    let name_lower = d.name.to_lowercase();
    let desc_lower = d
        .desc
        .as_ref()
        .map(|desc| desc.to_lowercase())
        .unwrap_or_default();
    d.flags.is_loopback()
        || name_lower == "lo"
        || name_lower.starts_with("lo:")
        || name_lower.contains("loopback")
        || desc_lower.contains("loopback")
        || name_lower.contains("npf_loopback")
}

fn is_permission_error(err: &pcap::Error) -> bool {
    let msg = format!("{:?}", err).to_lowercase();
    msg.contains("cap_net_raw")
        || msg.contains("permission")
        || msg.contains("operation not permitted")
        || msg.contains("eacces")
        || msg.contains("eperm")
}

pub fn start_capture(flow_manager: Arc<Mutex<FlowManager>>) {
    let mut devices_to_capture: Vec<Device> = Vec::new();
    let all_devices = Device::list().unwrap_or_default();

    // 1. Respect explicit N3XA_INTERFACE override if configured
    if let Ok(iface_override) = std::env::var("N3XA_INTERFACE") {
        let target = iface_override.trim();
        if !target.is_empty() {
            if let Some(found) = all_devices.iter().find(|d| d.name == target) {
                println!(
                    "Using configured capture interface: {} - {:?}",
                    found.name, found.desc
                );
                devices_to_capture.push(found.clone());
            } else {
                eprintln!(
                    "WARNING: Configured N3XA_INTERFACE '{}' not found among pcap devices; falling back to auto-selection.",
                    target
                );
            }
        }
    }

    // 2. Auto-select default device + loopback (skip separate loopback if using Linux 'any' pseudo-device)
    if devices_to_capture.is_empty() {
        let default_device = match Device::lookup() {
            Ok(Some(d)) => Some(d),
            _ => None,
        };

        let captures_all_interfaces = default_device
            .as_ref()
            .map(|d| d.name == "any")
            .unwrap_or(false);

        if let Some(ref d) = default_device {
            println!("Found default capture device: {} - {:?}", d.name, d.desc);
            devices_to_capture.push(d.clone());
        }

        if !captures_all_interfaces {
            for d in all_devices {
                if is_loopback_device(&d) {
                    let already_added = devices_to_capture
                        .iter()
                        .any(|existing| existing.name == d.name);
                    if !already_added {
                        println!("Found loopback capture device: {} - {:?}", d.name, d.desc);
                        devices_to_capture.push(d);
                    }
                }
            }
        }
    }

    if devices_to_capture.is_empty() {
        eprintln!("WARNING: No packet capture devices found. Live network capture is inactive.");
        return;
    }

    for device in devices_to_capture {
        let fm = Arc::clone(&flow_manager);
        let device_name = device.name.clone();
        thread::spawn(move || {
            println!("Starting capture thread on: {}", device_name);
            let builder = match Capture::from_device(device) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!(
                        "Failed to initialize capture handle for {}: {:?}",
                        device_name, e
                    );
                    return;
                }
            };

            let mut cap = match builder.promisc(true).snaplen(65535).timeout(100).open() {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Failed to open device capture on {}: {:?}", device_name, e);
                    if cfg!(target_os = "linux") && is_permission_error(&e) {
                        let exe_hint = std::env::current_exe()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|_| "./n3xa-core/target/release/n3xa".to_string());
                        eprintln!(
                            "[!] Linux least-privilege guidance: grant CAP_NET_RAW/CAP_NET_ADMIN instead of running permanently as root:\n    sudo setcap cap_net_raw,cap_net_admin=eip \"{}\"",
                            exe_hint
                        );
                    }
                    return;
                }
            };

            let link_type = cap.get_datalink();
            println!("Device {} datalink type: {:?}", device_name, link_type);

            loop {
                match cap.next_packet() {
                    Ok(packet) => {
                        if let Some(parsed) = parse_packet_detailed(packet.data, link_type) {
                            let mut fm_lock = fm.lock().unwrap_or_else(|e| e.into_inner());
                            fm_lock.process_packet_telemetry(crate::flow::PacketTelemetry {
                                src_ip: parsed.src_ip,
                                dst_ip: parsed.dst_ip,
                                src_port: parsed.src_port,
                                dst_port: parsed.dst_port,
                                proto: parsed.proto,
                                length: parsed.length,
                                tcp_flags: parsed.tcp_flags,
                                payload_sample: &parsed.payload_sample,
                            });
                        }
                    }
                    Err(pcap::Error::TimeoutExpired) => continue,
                    Err(e) => {
                        eprintln!("Capture error on {}: {:?}", device_name, e);
                        break;
                    }
                }
            }
        });
    }
}

fn candidate_offsets_for_linktype(data: &[u8], link_type: pcap::Linktype) -> Vec<usize> {
    match link_type {
        pcap::Linktype::RAW | pcap::Linktype(12) => vec![0],
        pcap::Linktype::NULL | pcap::Linktype::LOOP => vec![4, 0],
        pcap::Linktype::ETHERNET => {
            if data.len() >= 18 && data[12] == 0x81 && data[13] == 0x00 {
                vec![18] // 802.1Q VLAN tag
            } else {
                vec![14]
            }
        }
        pcap::Linktype(113) => vec![16], // LINUX_SLL
        pcap::Linktype(276) => vec![20], // LINUX_SLL2
        _ => vec![0, 4, 14, 16, 20],
    }
}

fn looks_like_http_port(port: u32) -> bool {
    matches!(port, 80 | 8080 | 8000 | 3000 | 5000 | 8888)
}

fn looks_like_http_prefix(payload: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"HEAD ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"HTTP/",
    ];
    PREFIXES.iter().any(|p| payload.starts_with(p))
}

/// Walk standard IPv6 extension headers (up to a bounded hop limit of 8) to locate L4 payload.
fn walk_ipv6_ext_headers(mut next_hdr: u32, mut payload: &[u8]) -> (u32, &[u8]) {
    for _ in 0..8 {
        match next_hdr {
            // Hop-by-Hop (0), Routing (43), Destination Options (60), Mobility (135)
            0 | 43 | 60 | 135 => {
                if payload.len() < 8 {
                    break;
                }
                let ext_len = (payload[1] as usize + 1) * 8;
                if payload.len() < ext_len {
                    break;
                }
                next_hdr = payload[0] as u32;
                payload = &payload[ext_len..];
            }
            // Fragment header (44): fixed 8 bytes; skip L4 parsing for non-initial fragments
            44 => {
                if payload.len() < 8 {
                    break;
                }
                let frag_offset = u16::from_be_bytes([payload[2], payload[3]]) & 0xFFF8;
                next_hdr = payload[0] as u32;
                payload = &payload[8..];
                if frag_offset != 0 {
                    return (next_hdr, &[]);
                }
            }
            _ => break,
        }
    }
    (next_hdr, payload)
}

/// Parse raw link-layer packet bytes into full L3/L4 + bounded HTTP payload telemetry.
pub fn parse_packet_detailed(data: &[u8], link_type: pcap::Linktype) -> Option<ParsedPacket> {
    let offsets = candidate_offsets_for_linktype(data, link_type);
    for offset in offsets {
        if data.len() < offset + 20 {
            continue;
        }
        // For Ethernet, enforce IPv4/IPv6 EtherType check to avoid false-positive parsing on ARP/non-IP frames
        if link_type == pcap::Linktype::ETHERNET {
            let et_idx = offset - 2;
            let ethertype = u16::from_be_bytes([data[et_idx], data[et_idx + 1]]);
            if ethertype != 0x0800 && ethertype != 0x86DD {
                continue;
            }
        }

        let ip_header = &data[offset..];
        let version = ip_header[0] >> 4;

        if version == 4 {
            let ihl = (ip_header[0] & 0x0F) as usize;
            let ip_header_len = ihl * 4;
            if ihl < 5 || ip_header.len() < ip_header_len {
                continue;
            }
            let total_len = u16::from_be_bytes([ip_header[2], ip_header[3]]) as u32;
            if total_len < ip_header_len as u32 {
                continue;
            }
            let proto = ip_header[9] as u32;
            let src_ip = Ipv4Addr::new(ip_header[12], ip_header[13], ip_header[14], ip_header[15])
                .to_string();
            let dst_ip = Ipv4Addr::new(ip_header[16], ip_header[17], ip_header[18], ip_header[19])
                .to_string();

            let l4 = &ip_header[ip_header_len..];
            let (src_port, dst_port, tcp_flags, payload_sample) = extract_l4_telemetry(proto, l4);

            return Some(ParsedPacket {
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                proto,
                length: total_len,
                tcp_flags,
                payload_sample,
            });
        } else if version == 6 {
            if ip_header.len() < 40 {
                continue;
            }
            let payload_len = u16::from_be_bytes([ip_header[4], ip_header[5]]) as u32;
            let next_header = ip_header[6] as u32;
            let total_len = 40 + payload_len;

            let src_bytes: [u8; 16] = ip_header[8..24].try_into().ok()?;
            let dst_bytes: [u8; 16] = ip_header[24..40].try_into().ok()?;
            let src_ip = Ipv6Addr::from(src_bytes).to_string();
            let dst_ip = Ipv6Addr::from(dst_bytes).to_string();

            let (l4_proto, l4) = walk_ipv6_ext_headers(next_header, &ip_header[40..]);
            let (src_port, dst_port, tcp_flags, payload_sample) =
                extract_l4_telemetry(l4_proto, l4);

            return Some(ParsedPacket {
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                proto: l4_proto,
                length: total_len,
                tcp_flags,
                payload_sample,
            });
        }
    }
    None
}

fn extract_l4_telemetry(proto: u32, l4: &[u8]) -> (u32, u32, u8, Vec<u8>) {
    let mut src_port = 0;
    let mut dst_port = 0;
    let mut tcp_flags = 0;
    let mut payload_sample = Vec::new();

    if proto == 6 && l4.len() >= 4 {
        src_port = u16::from_be_bytes([l4[0], l4[1]]) as u32;
        dst_port = u16::from_be_bytes([l4[2], l4[3]]) as u32;
        if l4.len() >= 14 {
            let data_offset = ((l4[12] >> 4) as usize) * 4;
            tcp_flags = l4[13];
            if data_offset >= 20 && l4.len() > data_offset {
                let app_payload = &l4[data_offset..];
                if looks_like_http_port(dst_port)
                    || looks_like_http_port(src_port)
                    || looks_like_http_prefix(app_payload)
                {
                    let take = app_payload.len().min(MAX_PAYLOAD_SAMPLE_BYTES);
                    payload_sample.extend_from_slice(&app_payload[..take]);
                }
            }
        }
    } else if proto == 17 && l4.len() >= 4 {
        src_port = u16::from_be_bytes([l4[0], l4[1]]) as u32;
        dst_port = u16::from_be_bytes([l4[2], l4[3]]) as u32;
    }

    (src_port, dst_port, tcp_flags, payload_sample)
}

/// Backward-compatible tuple packet parser API.
pub fn parse_packet(
    data: &[u8],
    link_type: pcap::Linktype,
) -> Option<(String, String, u32, u32, u32, u32)> {
    parse_packet_detailed(data, link_type).map(|p| {
        (
            p.src_ip, p.dst_ip, p.src_port, p.dst_port, p.proto, p.length,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ipv4_packet() {
        let mut pkt = vec![0u8; 24];
        pkt[0] = 0x45;
        pkt[2] = 0x00;
        pkt[3] = 0x18;
        pkt[9] = 6;
        pkt[12] = 192;
        pkt[13] = 168;
        pkt[14] = 1;
        pkt[15] = 100;
        pkt[16] = 10;
        pkt[17] = 0;
        pkt[18] = 0;
        pkt[19] = 1;
        pkt[20] = 0x1F;
        pkt[21] = 0x90;
        pkt[22] = 0x00;
        pkt[23] = 0x50;

        let parsed = parse_packet(&pkt, pcap::Linktype::RAW);
        assert!(parsed.is_some());
        let (src, dst, sport, dport, proto, len) = parsed.unwrap();
        assert_eq!(src, "192.168.1.100");
        assert_eq!(dst, "10.0.0.1");
        assert_eq!(sport, 8080);
        assert_eq!(dport, 80);
        assert_eq!(proto, 6);
        assert_eq!(len, 24);
    }

    #[test]
    fn test_parse_ipv6_packet_sec17() {
        let mut pkt = vec![0u8; 44];
        pkt[0] = 0x60;
        pkt[4] = 0x00;
        pkt[5] = 0x04;
        pkt[6] = 17;
        pkt[7] = 64;
        pkt[23] = 1;
        pkt[24] = 0x20;
        pkt[25] = 0x01;
        pkt[26] = 0x0d;
        pkt[27] = 0xb8;
        pkt[39] = 1;
        pkt[40] = 0x14;
        pkt[41] = 0xE9;
        pkt[42] = 0x00;
        pkt[43] = 0x35;

        let parsed = parse_packet(&pkt, pcap::Linktype::RAW);
        assert!(parsed.is_some(), "IPv6 packet must be parsed successfully");
        let (src, dst, sport, dport, proto, len) = parsed.unwrap();
        assert_eq!(src, "::1");
        assert_eq!(dst, "2001:db8::1");
        assert_eq!(sport, 5353);
        assert_eq!(dport, 53);
        assert_eq!(proto, 17);
        assert_eq!(len, 44);
    }

    #[test]
    fn test_parse_truncated_ipv6_fails_gracefully_sec17() {
        let pkt = vec![0x60, 0x00, 0x00, 0x00, 0x00, 0x10];
        let parsed = parse_packet(&pkt, pcap::Linktype::NULL);
        assert!(parsed.is_none());
    }

    #[test]
    fn test_parse_non_ip_packet_returns_none() {
        let pkt = vec![0xFF; 50];
        let parsed = parse_packet(&pkt, pcap::Linktype::ETHERNET);
        assert!(parsed.is_none());
    }

    #[test]
    fn test_parse_linux_sll_and_tcp_http_payload() {
        // 16-byte LINUX_SLL header + 20-byte IPv4 + 20-byte TCP + HTTP payload
        let http = b"GET /login?user=admin' UNION SELECT 1-- HTTP/1.1\r\nHost: target\r\n\r\n";
        let total_ip_len = 20 + 20 + http.len();
        let mut pkt = vec![0u8; 16 + total_ip_len];
        pkt[14] = 0x08;
        pkt[15] = 0x00; // IPv4

        let ip = &mut pkt[16..];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(total_ip_len as u16).to_be_bytes());
        ip[9] = 6; // TCP
        ip[12..16].copy_from_slice(&[203, 0, 113, 150]);
        ip[16..20].copy_from_slice(&[192, 168, 1, 10]);

        let tcp = &mut ip[20..];
        tcp[0..2].copy_from_slice(&54321u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
        tcp[12] = 0x50; // data offset = 5 (20 bytes)
        tcp[13] = TCP_FLAG_ACK | TCP_FLAG_PSH;
        tcp[20..].copy_from_slice(http);

        let parsed = parse_packet_detailed(&pkt, pcap::Linktype(113)).unwrap();
        assert_eq!(parsed.src_ip, "203.0.113.150");
        assert_eq!(parsed.dst_port, 80);
        assert_eq!(parsed.tcp_flags, TCP_FLAG_ACK | TCP_FLAG_PSH);
        assert!(parsed.payload_sample.starts_with(b"GET /login"));
    }

    #[test]
    fn test_parse_malformed_ipv4_ihl_rejected() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x42; // Invalid IHL=2 (< 5)
        pkt[2] = 0x00;
        pkt[3] = 0x28;
        assert!(parse_packet_detailed(&pkt, pcap::Linktype::RAW).is_none());
    }

    #[test]
    fn test_parse_ipv6_with_extension_headers() {
        // IPv6 (40B) -> Hop-by-Hop (0, 8B) -> TCP (6, 20B)
        let mut pkt = vec![0u8; 68];
        pkt[0] = 0x60;
        pkt[4] = 0x00;
        pkt[5] = 0x1C; // payload_len = 28
        pkt[6] = 0; // Hop-by-Hop ext header
        pkt[23] = 1; // ::1
        pkt[24] = 0x20;
        pkt[25] = 0x01;
        pkt[39] = 2; // 2001::2
                     // Hop-by-Hop at [40..48]: next_hdr = 6 (TCP), len = 0 ((0+1)*8 = 8 bytes)
        pkt[40] = 6;
        pkt[41] = 0;
        // TCP at [48..68]: sport=12345, dport=443
        pkt[48..50].copy_from_slice(&12345u16.to_be_bytes());
        pkt[50..52].copy_from_slice(&443u16.to_be_bytes());

        let parsed = parse_packet_detailed(&pkt, pcap::Linktype::RAW).unwrap();
        assert_eq!(parsed.proto, 6);
        assert_eq!(parsed.src_port, 12345);
        assert_eq!(parsed.dst_port, 443);
    }
}
