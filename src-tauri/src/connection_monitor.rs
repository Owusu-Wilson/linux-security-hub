//! Background connection monitor.
//!
//! Socket and journal visibility requires root on a normal multi-user system,
//! so the protected reads go through the privileged helper. The helper bounds
//! the returned rows and the query window. If the service is unavailable or
//! this account is not enrolled, the monitor simply skips that poll rather
//! than falling back to incomplete or unprivileged data.

use crate::alerts::generate_alert;
use crate::privileged_client;
use crate::types::Severity;
use security_hub_protocol::ConnectionInfo;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use tauri::AppHandle;
use tauri_plugin_notification::NotificationExt;

const SSH_PORT: u16 = 22;
const BRUTE_FORCE_THRESHOLD: u32 = 5;
const SCAN_THRESHOLD: usize = 15;
const SCAN_WINDOW_SECS: u64 = 120;
const POLL_INTERVAL_SECS: u64 = 10;

struct PortScanTracker {
    hits: HashMap<String, (HashSet<u16>, Instant)>,
}

impl PortScanTracker {
    fn new() -> Self {
        Self {
            hits: HashMap::new(),
        }
    }

    fn record(&mut self, ip: String, port: u16) -> bool {
        let now = Instant::now();
        let cutoff = now - Duration::from_secs(SCAN_WINDOW_SECS);
        if let Some((_ports, started)) = self.hits.get(&ip) {
            if *started < cutoff {
                self.hits.insert(ip.clone(), (HashSet::new(), now));
            }
        }
        let entry = self
            .hits
            .entry(ip)
            .or_insert_with(|| (HashSet::new(), now));
        entry.0.insert(port);
        entry.0.len() >= SCAN_THRESHOLD
    }

    fn cleanup(&mut self) {
        let now = Instant::now();
        let cutoff = now - Duration::from_secs(SCAN_WINDOW_SECS);
        self.hits.retain(|_, (_, started)| *started > cutoff);
    }
}

fn send_native_notification(app: &AppHandle, title: &str, body: &str) {
    let _ = app
        .notification()
        .builder()
        .title(title)
        .body(body)
        .show();
}

fn port_of(address: &str) -> Option<u16> {
    address.rsplit_once(':').and_then(|(_, port)| port.parse().ok())
}

/// Extract the peer address, handling IPv6 brackets and wildcard listeners.
fn remote_ip(address: &str) -> Option<String> {
    if address.ends_with(":*") || address == "*:*" {
        return None;
    }
    let host = if let Some(rest) = address.strip_prefix('[') {
        rest.split_once("]:").map(|(host, _)| host)?
    } else {
        address.rsplit_once(':').map(|(host, _)| host)?
    };
    if host.is_empty() || matches!(host, "*" | "0.0.0.0" | "::") {
        return None;
    }
    Some(host.to_string())
}

fn fetch_connections() -> Vec<ConnectionInfo> {
    // A missing service is expected during onboarding; do not turn every poll
    // into an alert. Authorization failures behave the same way.
    privileged_client::active_connections_blocking().unwrap_or_default()
}

fn check_ssh_connections(app: &AppHandle, known_ssh: &mut HashSet<String>) {
    let mut current_ssh: HashSet<String> = HashSet::new();

    for row in fetch_connections() {
        if port_of(&row.local_address) != Some(SSH_PORT) {
            continue;
        }
        let Some(ip) = remote_ip(&row.remote_address) else {
            continue;
        };
        let key = format!("{ip}:{}", port_of(&row.remote_address).unwrap_or(0));
        current_ssh.insert(key.clone());
        if !known_ssh.contains(&key) {
            let desc = format!("New SSH connection from {ip}");
            generate_alert(app, Severity::Medium, "connection_monitor", &desc);
            send_native_notification(app, "SSH Connection Detected", &desc);
        }
    }
    *known_ssh = current_ssh;
}

fn check_brute_force(app: &AppHandle, alerted: &mut HashMap<String, u32>) {
    let failures = match privileged_client::ssh_auth_failures_blocking(10) {
        Ok(failures) => failures,
        Err(_) => return,
    };

    let observed: HashSet<String> = failures.iter().map(|row| row.ip.clone()).collect();
    alerted.retain(|ip, _| observed.contains(ip));

    for row in failures {
        let previously_alerted = alerted.get(&row.ip).copied().unwrap_or(0);
        if row.failures >= BRUTE_FORCE_THRESHOLD && previously_alerted < BRUTE_FORCE_THRESHOLD {
            let desc = format!(
                "Possible brute-force attack from {} ({} failed attempts)",
                row.ip, row.failures
            );
            generate_alert(app, Severity::High, "connection_monitor", &desc);
            send_native_notification(app, "Brute Force Detected", &desc);
        }
        alerted.insert(row.ip, row.failures);
    }
}

fn check_port_scan(app: &AppHandle, tracker: &mut PortScanTracker) {
    for row in fetch_connections() {
        if row.state != "SYN-RECV" && row.state != "LAST-ACK" {
            continue;
        }
        let Some(local_port) = port_of(&row.local_address) else {
            continue;
        };
        if local_port == 0 {
            continue;
        }
        let Some(ip) = remote_ip(&row.remote_address) else {
            continue;
        };
        if tracker.record(ip.clone(), local_port) {
            let desc = format!(
                "Possible port scan detected from {ip} (hit {SCAN_THRESHOLD} ports)"
            );
            generate_alert(app, Severity::High, "connection_monitor", &desc);
            send_native_notification(app, "Port Scan Detected", &desc);
            tracker.cleanup();
        }
    }
    tracker.cleanup();
}

pub fn start_connection_monitor(app_handle: AppHandle) {
    std::thread::spawn(move || {
        let mut brute_force: HashMap<String, u32> = HashMap::new();
        let mut port_scan = PortScanTracker::new();
        let mut known_ssh: HashSet<String> = HashSet::new();

        loop {
            std::thread::sleep(Duration::from_secs(POLL_INTERVAL_SECS));
            check_ssh_connections(&app_handle, &mut known_ssh);
            check_brute_force(&app_handle, &mut brute_force);
            check_port_scan(&app_handle, &mut port_scan);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_peer_addresses_and_skips_wildcards() {
        assert_eq!(remote_ip("203.0.113.9:51234").as_deref(), Some("203.0.113.9"));
        assert_eq!(
            remote_ip("[2001:db8::1]:51234").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(remote_ip("0.0.0.0:*"), None);
        assert_eq!(remote_ip("*:*"), None);
        assert_eq!(remote_ip("0.0.0.0:22"), None);
    }

    #[test]
    fn parses_local_ports() {
        assert_eq!(port_of("192.168.1.2:22"), Some(22));
        assert_eq!(port_of("[::]:443"), Some(443));
        assert_eq!(port_of("bad"), None);
    }
}
