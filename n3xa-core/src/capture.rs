use pcap::{Capture, Device};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::thread;
use crate::flow::FlowManager;

pub fn start_capture(flow_manager: Arc<Mutex<FlowManager>>) {
    // Attempt to capture on default device
    let default_device = match Device::lookup() {
        Ok(Some(d)) => Some(d),
        _ => None,
    };

    let mut devices_to_capture = Vec::new();
    if let Some(ref d) = default_device {
        println!("Found default capture device: {} - {:?}", d.name, d.desc);
        devices_to_capture.push(d.clone());
    }

    // Also look for loopback devices so local simulation works
    if let Ok(devices) = Device::list() {
        for d in devices {
            let name_lower = d.name.to_lowercase();
            let desc_lower = d.desc.as_ref().map(|desc| desc.to_lowercase()).unwrap_or_default();
            if name_lower.contains("loopback") || desc_lower.contains("loopback") || name_lower.contains("npf_loopback") {
                if default_device.as_ref().map(|def| def.name != d.name).unwrap_or(true) {
                    println!("Found loopback capture device: {} - {:?}", d.name, d.desc);
                    devices_to_capture.push(d);
                }
            }
        }
    }

    if devices_to_capture.is_empty() {
        eprintln!("WARNING: No packet capture devices found.");
        return;
    }

    for device in devices_to_capture {
        let fm = Arc::clone(&flow_manager);
        let device_name = device.name.clone();
        thread::spawn(move || {
            println!("Starting capture thread on: {}", device_name);
            let mut cap = match Capture::from_device(device)
                .unwrap()
                .promisc(true)
                .snaplen(65535)
                .timeout(100)
                .open()
            {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Failed to open device capture: {:?}", e);
                    return;
                }
            };

            let link_type = cap.get_datalink();
            println!("Device datalink type: {:?}", link_type);

            let is_loopback = device_name.to_lowercase().contains("loopback");

            loop {
                match cap.next_packet() {
                    Ok(packet) => {
                        if is_loopback {
                            if let Some((src_ip, dst_ip, src_port, dst_port, proto, length)) = parse_packet(&packet.data, link_type) {
                                if src_port != 5000 && dst_port != 5000 && src_port != 50575 && dst_port != 50575 && src_port != 1962 && dst_port != 1962 && dst_port != 4081 && src_port != 4081 && dst_port != 4083 && src_port != 4083 {
                                    println!("[DEBUG] Parsed loopback packet: {} -> {} (src_port: {}, dst_port: {}, proto: {}, len: {})", src_ip, dst_ip, src_port, dst_port, proto, length);
                                }
                            } else {
                                // Print first 16 bytes of packet data to see headers
                                let hex: Vec<String> = packet.data.iter().take(16).map(|b| format!("{:02X}", b)).collect();
                                println!("[DEBUG] Failed to parse loopback packet of length {}: hex={:?}", packet.data.len(), hex);
                            }
                        }
                        if let Some((src_ip, dst_ip, src_port, dst_port, proto, length)) = parse_packet(&packet.data, link_type) {
                            let mut fm_lock = fm.lock().unwrap();
                            fm_lock.process_packet(src_ip, dst_ip, src_port, dst_port, proto, length);
                        }
                    }
                    Err(pcap::Error::TimeoutExpired) => {
                        // Normal timeout, loop again
                        continue;
                    }
                    Err(e) => {
                        eprintln!("Capture error on {}: {:?}", device_name, e);
                        break;
                    }
                }
            }
        });
    }
}

pub fn parse_packet(data: &[u8], _link_type: pcap::Linktype) -> Option<(String, String, u32, u32, u32, u32)> {
    // Dynamically search for IPv4 or IPv6 header starting at offset 0 (RAW/VPN), 4 (NULL/LOOPBACK), or 14 (ETHERNET)
    let offsets = [0, 4, 14];
    for &offset in &offsets {
        if data.len() < offset + 20 {
            continue;
        }
        let ip_header = &data[offset..];
        let version = ip_header[0] >> 4;

        // IPv4 packet parsing
        if version == 4 {
            let ihl = (ip_header[0] & 0x0F) as usize;
            if ihl >= 5 && ip_header.len() >= ihl * 4 {
                let ip_header_len = ihl * 4;
                let proto = ip_header[9] as u32;
                let src_ip = Ipv4Addr::new(ip_header[12], ip_header[13], ip_header[14], ip_header[15]).to_string();
                let dst_ip = Ipv4Addr::new(ip_header[16], ip_header[17], ip_header[18], ip_header[19]).to_string();
                let total_len = u16::from_be_bytes([ip_header[2], ip_header[3]]) as u32;

                let mut src_port = 0;
                let mut dst_port = 0;

                if (proto == 6 || proto == 17) && ip_header.len() >= ip_header_len + 4 {
                    let layer4_header = &ip_header[ip_header_len..];
                    src_port = u16::from_be_bytes([layer4_header[0], layer4_header[1]]) as u32;
                    dst_port = u16::from_be_bytes([layer4_header[2], layer4_header[3]]) as u32;
                }

                return Some((src_ip, dst_ip, src_port, dst_port, proto, total_len));
            }
        }
        // IPv6 packet header parsing and field extraction
        else if version == 6 {
            if ip_header.len() >= 40 {
                let payload_len = u16::from_be_bytes([ip_header[4], ip_header[5]]) as u32;
                let next_header = ip_header[6] as u32;
                let total_len = 40 + payload_len;

                let src_bytes: [u8; 16] = ip_header[8..24].try_into().unwrap_or([0; 16]);
                let dst_bytes: [u8; 16] = ip_header[24..40].try_into().unwrap_or([0; 16]);
                let src_ip = Ipv6Addr::from(src_bytes).to_string();
                let dst_ip = Ipv6Addr::from(dst_bytes).to_string();

                let mut src_port = 0;
                let mut dst_port = 0;

                // If TCP (6) or UDP (17) header follows the 40-byte IPv6 header
                if (next_header == 6 || next_header == 17) && ip_header.len() >= 44 {
                    let l4 = &ip_header[40..];
                    src_port = u16::from_be_bytes([l4[0], l4[1]]) as u32;
                    dst_port = u16::from_be_bytes([l4[2], l4[3]]) as u32;
                }

                return Some((src_ip, dst_ip, src_port, dst_port, next_header, total_len));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ipv4_packet() {
        // Construct a raw 20-byte IPv4 + 4-byte TCP packet
        let mut pkt = vec![0u8; 24];
        pkt[0] = 0x45; // Version 4, IHL 5
        pkt[2] = 0x00; pkt[3] = 0x18; // Total len 24
        pkt[9] = 6;    // TCP
        // Src: 192.168.1.100
        pkt[12] = 192; pkt[13] = 168; pkt[14] = 1; pkt[15] = 100;
        // Dst: 10.0.0.1
        pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 1;
        // Src port 8080 (0x1F90), Dst port 80 (0x0050)
        pkt[20] = 0x1F; pkt[21] = 0x90;
        pkt[22] = 0x00; pkt[23] = 0x50;

        let parsed = parse_packet(&pkt, pcap::Linktype::NULL);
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
        // Construct a 40-byte IPv6 + 4-byte UDP packet
        let mut pkt = vec![0u8; 44];
        pkt[0] = 0x60; // Version 6
        pkt[4] = 0x00; pkt[5] = 0x04; // Payload len 4
        pkt[6] = 17;   // UDP
        pkt[7] = 64;   // Hop limit

        // Src: ::1 (loopback)
        pkt[23] = 1;
        // Dst: 2001:db8::1
        pkt[24] = 0x20; pkt[25] = 0x01; pkt[26] = 0x0d; pkt[27] = 0xb8;
        pkt[39] = 1;

        // Src port 5353 (0x14E9), Dst port 53 (0x0035)
        pkt[40] = 0x14; pkt[41] = 0xE9;
        pkt[42] = 0x00; pkt[43] = 0x35;

        let parsed = parse_packet(&pkt, pcap::Linktype::NULL);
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
        // Truncated IPv6 (< 40 bytes)
        let pkt = vec![0x60, 0x00, 0x00, 0x00, 0x00, 0x10];
        let parsed = parse_packet(&pkt, pcap::Linktype::NULL);
        assert!(parsed.is_none());
    }

    #[test]
    fn test_parse_non_ip_packet_returns_none() {
        let pkt = vec![0xFF; 50]; // Not IPv4 or IPv6
        let parsed = parse_packet(&pkt, pcap::Linktype::NULL);
        assert!(parsed.is_none());
    }
}
