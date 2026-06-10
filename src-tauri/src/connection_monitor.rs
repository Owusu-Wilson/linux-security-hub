use crate::alerts::generate_alert;
use crate::types::Severity;
use std::collections::{HashMap, HashSet};
use std::process::Command;
use std::time::{Duration, Instant};
use tauri::AppHandle;
use tauri_plugin_notification::NotificationExt;

const SSH_PORT: &str = "22";
const BRUTE_FORCE_THRESHOLD: usize = 5;
const BRUTE_FORCE_WINDOW_SECS: u64 = 300;
const SCAN_THRESHOLD: usize = 15;
const SCAN_WINDOW_SECS: u64 = 120;
const POLL_INTERVAL_SECS: u64 = 10;

struct BruteForceTracker {
    attempts: HashMap<String, Vec<Instant>>,
}

impl BruteForceTracker {
    fn new() -> Self {
        Self { attempts: HashMap::new() }
    }

    fn record_attempt(&mut self, ip: String) -> bool {
        let now = Instant::now();
        let cutoff = now - Duration::from_secs(BRUTE_FORCE_WINDOW_SECS);
        let entries = self.attempts.entry(ip.clone()).or_default();
        entries.retain(|t| *t > cutoff);
        entries.push(now);
        entries.len() >= BRUTE_FORCE_THRESHOLD
    }

    fn cleanup(&mut self) {
        let now = Instant::now();
        let cutoff = now - Duration::from_secs(BRUTE_FORCE_WINDOW_SECS);
        self.attempts.retain(|_, times| {
            times.retain(|t| *t > cutoff);
            !times.is_empty()
        });
    }
}

struct PortScanTracker {
    hits: HashMap<String, (HashSet<u16>, Instant)>,
}

impl PortScanTracker {
    fn new() -> Self {
        Self { hits: HashMap::new() }
    }

    fn record(&mut self, ip: String, port: u16) -> bool {
        let now = Instant::now();
        let cutoff = now - Duration::from_secs(SCAN_WINDOW_SECS);
        if let Some((_ports, started)) = self.hits.get(&ip) {
            if *started < cutoff {
                let entry = (HashSet::new(), now);
                self.hits.insert(ip.clone(), entry);
            }
        }
        let entry = self.hits.entry(ip.clone()).or_insert_with(|| (HashSet::new(), now));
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
    let _ = app.notification()
        .builder()
        .title(title)
        .body(body)
        .show();
}

fn check_ssh_connections(app: &AppHandle, known_ssh: &mut HashSet<String>) {
    let output = Command::new("ss")
        .args(["-tunap"])
        .output();
    let output = match output {
        Ok(o) if o.status.success() => o,
        _ => return,
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut current_ssh: HashSet<String> = HashSet::new();

    for line in stdout.lines() {
        if !line.contains(&format!(":{SSH_PORT} ")) {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 { continue; }
        let remote = parts[4];
        if remote == "0.0.0.0:*" || remote.starts_with('[') || remote == "*:*" {
            continue;
        }
        let key = remote.to_string();
        current_ssh.insert(key.clone());
        if !known_ssh.contains(&key) && remote != "0.0.0.0:*" {
            let ip = remote.split(':').next().unwrap_or(remote);
            let desc = format!("New SSH connection from {}", ip);
            generate_alert(app, Severity::Medium, "connection_monitor", &desc);
            send_native_notification(app, "SSH Connection Detected", &desc);
        }
    }
    *known_ssh = current_ssh;
}

fn check_brute_force(app: &AppHandle, tracker: &mut BruteForceTracker) {
    let output = Command::new("journalctl")
        .args(["-u", "sshd", "-n", "200", "--no-pager", "--since", "10 min ago"])
        .output();
    let output = match output {
        Ok(o) if o.status.success() => o,
        _ => return,
    };
    let stdout = String::from_utf8_lossy(&output.stdout);

    for line in stdout.lines() {
        if !line.contains("Failed password") {
            continue;
        }
        let ip = line.split_whitespace()
            .filter_map(|w| {
                let w = w.trim_matches(|c: char| c == ':' || c == '\'' || c == '"');
                if w.contains('.') && w.chars().all(|c| c.is_ascii_digit() || c == '.') {
                    Some(w.to_string())
                } else {
                    None
                }
            })
            .next();
        if let Some(ip) = ip {
            if tracker.record_attempt(ip.clone()) {
                let desc = format!("Possible brute-force attack from {} ({} failed attempts)", ip, BRUTE_FORCE_THRESHOLD);
                generate_alert(app, Severity::High, "connection_monitor", &desc);
                send_native_notification(app, "Brute Force Detected", &desc);
                tracker.cleanup();
            }
        }
    }
    tracker.cleanup();
}

fn check_port_scan(app: &AppHandle, tracker: &mut PortScanTracker) {
    let output = Command::new("ss")
        .args(["-tunap"])
        .output();
    let output = match output {
        Ok(o) if o.status.success() => o,
        _ => return,
    };
    let stdout = String::from_utf8_lossy(&output.stdout);

    for line in stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 { continue; }
        let state = parts[1];
        if state != "SYN-RECV" && state != "LAST-ACK" {
            continue;
        }
        let local = parts[3];
        let local_port: u16 = local.split(':').last().and_then(|p| p.parse().ok()).unwrap_or(0);
        if local_port == 0 { continue; }

        let remote = parts[4].split(':').next().unwrap_or("");
        if remote.is_empty() || remote == "0.0.0.0" || remote.starts_with('[') {
            continue;
        }
        let ip = remote.to_string();
        if tracker.record(ip.clone(), local_port) {
            let desc = format!("Possible port scan detected from {} (hit {} ports)", ip, SCAN_THRESHOLD);
            generate_alert(app, Severity::High, "connection_monitor", &desc);
            send_native_notification(app, "Port Scan Detected", &desc);
            tracker.cleanup();
        }
    }
    tracker.cleanup();
}

pub fn start_connection_monitor(app_handle: AppHandle) {
    std::thread::spawn(move || {
        let mut brute_force = BruteForceTracker::new();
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
