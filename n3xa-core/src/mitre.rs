pub fn get_stage(label: &str) -> &'static str {
    match label {
        "Port Scan" | "PortScan" | "Network Scan" => "Reconnaissance",
        "Brute Force"
        | "SSH-Patator"
        | "FTP-Patator"
        | "Web Attack - Brute Force"
        | "Web Attack \u{fffd} Brute Force" => "Credential Access",
        "FILE INTEGRITY ALERT" | "Backdoor" => "Persistence",
        "DoS Hulk" | "DoS GoldenEye" | "DoS Slowloris" | "DoS slowloris" | "DoS Slowhttptest"
        | "DDoS" => "Impact (DoS)",
        "Heartbleed" => "Impact (Info Leak)",
        "Exploits"
        | "Web Attack - SQL Injection"
        | "Web Attack - XSS"
        | "Web Attack \u{fffd} XSS" => "Exploitation",
        "Bot" => "C2 / Impact",
        "BENIGN" => "Normal",
        "Zero-Day Anomaly" => "Unknown (Behavioral)",
        "Anomalous Admin Session" => "Insider Threat",
        _ => "Unclassified",
    }
}
