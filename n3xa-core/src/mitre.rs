pub fn get_stage(label: &str) -> &'static str {
    match label {
        "Port Scan" | "Network Scan" => "Reconnaissance",
        "Brute Force" | "SSH-Patator" | "FTP-Patator" => "Credential Access",
        "FILE INTEGRITY ALERT" | "Backdoor" => "Persistence",
        "DoS Hulk" | "DoS GoldenEye" | "DoS Slowloris" | "DoS Slowhttptest" => "Impact (DoS)",
        "Heartbleed" => "Impact (Info Leak)",
        "Exploits" | "Web Attack - SQL Injection" | "Web Attack - XSS" => "Exploitation",
        "Bot" => "C2 / Impact",
        "BENIGN" => "Normal",
        "Zero-Day Anomaly" => "Unknown (Behavioral)",
        _ => "Unclassified",
    }
}
