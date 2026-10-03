use std::path::Path;

fn main() {
    println!("cargo:rerun-if-env-changed=NPCAP_SDK_PATH");

    // 1. Check NPCAP_SDK_PATH env var
    if let Ok(path) = std::env::var("NPCAP_SDK_PATH") {
        let p = Path::new(&path);
        let lib_path = if p.join("Lib/x64").exists() {
            p.join("Lib/x64")
        } else {
            p.to_path_buf()
        };
        if lib_path.exists() {
            println!("cargo:rustc-link-search=native={}", lib_path.display());
            return;
        }
    }

    // 2. Check candidate relative paths
    let candidates = [
        "../npcap-sdk/Lib/x64",
        "../../npcap-sdk/Lib/x64",
        "npcap-sdk/Lib/x64",
        "C:\\Program Files\\Npcap SDK\\Lib\\x64",
    ];

    for candidate in &candidates {
        if Path::new(candidate).exists() {
            println!("cargo:rustc-link-search=native={}", candidate);
            return;
        }
    }

    // Default fallback
    println!("cargo:rustc-link-search=native=../npcap-sdk/Lib/x64");
}
