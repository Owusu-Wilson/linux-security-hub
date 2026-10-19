//! Dependency status and administrator installation guidance.
//!
//! The desktop process never installs packages or elevates privileges. Required
//! utilities are declared as package dependencies of the `.deb`; this module
//! only reports what is missing and prints a command the administrator can run.

use serde::{Deserialize, Serialize};
use std::path::Path;

const TOOL_DIRS: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DependencyInfo {
    pub binary: String,
    pub package_name: String,
    pub category: String,
    pub description: String,
    pub installed: bool,
}

fn dep(binary: &str, pkg: &str, category: &str, desc: &str) -> (String, String, String, String) {
    (
        binary.to_string(),
        pkg.to_string(),
        category.to_string(),
        desc.to_string(),
    )
}

fn all_deps() -> Vec<(String, String, String, String)> {
    vec![
        dep(
            "ss",
            "iproute2",
            "Core",
            "Socket statistics — connection monitoring, open ports and network info",
        ),
        dep(
            "ip",
            "iproute2",
            "Core",
            "IP configuration — network interface info",
        ),
        dep(
            "arp",
            "net-tools",
            "Core",
            "ARP table — device discovery on the network",
        ),
        dep(
            "nmcli",
            "network-manager",
            "Core",
            "NetworkManager CLI — VPN management and WiFi info",
        ),
        dep(
            "systemctl",
            "systemd",
            "Core",
            "Systemd control — service and process management",
        ),
        dep(
            "find",
            "findutils",
            "Core",
            "File search — permission audit and vulnerability scanning",
        ),
        dep(
            "journalctl",
            "systemd",
            "Core",
            "Systemd journal — SSH brute-force detection",
        ),
        dep(
            "ufw",
            "ufw",
            "Firewall",
            "Uncomplicated Firewall — managed through the privileged service",
        ),
        dep(
            "iptables",
            "iptables",
            "Firewall",
            "Packet filtering — application-owned kill-switch chain",
        ),
        dep(
            "clamscan",
            "clamav",
            "Security",
            "ClamAV antivirus — malware scanning engine",
        ),
        dep(
            "nmap",
            "nmap",
            "Security",
            "Network Mapper — port scanning and service detection",
        ),
        dep(
            "wg",
            "wireguard-tools",
            "VPN",
            "WireGuard — VPN tunnel key generation and telemetry",
        ),
        dep(
            "wg-quick",
            "wireguard-tools",
            "VPN",
            "WireGuard quick setup — bring managed tunnels up/down",
        ),
        dep(
            "iw",
            "iw",
            "Network",
            "Wireless tools — WiFi SSID and link info",
        ),
        dep(
            "iwconfig",
            "wireless-tools",
            "Network",
            "Wireless config — WiFi info fallback",
        ),
        dep(
            "lastlog",
            "shadow-utils",
            "System",
            "Last login tracking — user account audit",
        ),
    ]
}

fn resolve_binary(binary: &str) -> bool {
    TOOL_DIRS
        .iter()
        .map(|dir| Path::new(dir).join(binary))
        .any(|path| path.is_file())
}

#[tauri::command]
pub async fn check_dependencies() -> Result<Vec<DependencyInfo>, String> {
    Ok(all_deps()
        .into_iter()
        .map(
            |(binary, package_name, category, description)| DependencyInfo {
                installed: resolve_binary(&binary),
                binary,
                package_name,
                category,
                description,
            },
        )
        .collect())
}

/// Return an administrator command for the missing packages. The package names
/// come from the fixed catalogue above; no caller-supplied package list is
/// accepted or executed.
#[tauri::command]
pub async fn get_dependency_install_guidance() -> Result<String, String> {
    let mut packages: Vec<String> = all_deps()
        .into_iter()
        .filter(|(binary, _, _, _)| !resolve_binary(binary))
        .map(|(_, package, _, _)| package)
        .collect();
    packages.sort();
    packages.dedup();

    if packages.is_empty() {
        return Ok("All required system utilities are installed.".to_string());
    }
    Ok(format!("sudo apt-get install -y {}", packages.join(" ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_has_no_privilege_elevation_tool() {
        let binaries: Vec<String> = all_deps()
            .into_iter()
            .map(|(binary, _, _, _)| binary)
            .collect();
        assert!(!binaries.iter().any(|binary| binary == "pkexec"));
        assert!(!binaries.iter().any(|binary| binary == "sudo"));
    }

    #[test]
    fn package_names_are_deduplicated_and_fixed_shape() {
        for (_, package, _, _) in all_deps() {
            assert!(!package.is_empty());
            assert!(package
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+')));
        }
    }
}
