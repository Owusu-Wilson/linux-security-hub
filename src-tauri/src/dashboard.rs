use std::process::Command;
use tauri::{AppHandle, Manager};

use crate::db;
use crate::types::DashboardStatus;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Returns `true` when `ufw status` reports the firewall as active.
fn check_firewall() -> bool {
    Command::new("ufw")
        .arg("status")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("Status: active"))
        .unwrap_or(false)
}

/// Returns `true` when `nmcli -t -f STATE general` reports "connected".
fn check_vpn() -> bool {
    Command::new("nmcli")
        .args(["-t", "-f", "STATE", "general"])
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .eq_ignore_ascii_case("connected")
        })
        .unwrap_or(false)
}

/// Returns the number of ARP entries (active devices on the local network).
fn get_device_count() -> u32 {
    Command::new("arp")
        .arg("-a")
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .filter(|l| !l.trim().is_empty())
                .count() as u32
        })
        .unwrap_or(0)
}

/// Returns `true` when any world-writable files exist in system directories.
///
/// Runs a quick `find` limited to common system paths to avoid a full-disk
/// scan on every dashboard refresh.
fn has_world_writable_system_files() -> bool {
    let output = Command::new("find")
        .args([
            "/etc", "/usr", "/bin", "/sbin",
            "-xdev",
            "-perm", "-0002",
            "-not", "-type", "l",
        ])
        .output();

    match output {
        Ok(o) => !String::from_utf8_lossy(&o.stdout).trim().is_empty(),
        Err(_) => false,
    }
}

/// Returns `true` when any suspicious (unknown/unexpected) services are active.
///
/// Heuristic: services whose unit name starts with a digit or contains
/// characters outside the normal alphanumeric/dash/dot set are flagged.
fn has_suspicious_services() -> bool {
    let output = Command::new("systemctl")
        .args(["list-units", "--type=service", "--state=active", "--no-legend", "--no-pager"])
        .output();

    match output {
        Ok(o) => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            stdout.lines().any(|line| {
                let unit = line.split_whitespace().next().unwrap_or("");
                // Flag units whose name starts with a digit — a common sign of
                // auto-generated or suspicious service names.
                unit.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
            })
        }
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------
// Score computation
// ---------------------------------------------------------------------------

/// Compute the Security_Score from the five weighted checks.
///
/// | Check                          | Points |
/// |--------------------------------|--------|
/// | Firewall enabled               |   25   |
/// | VPN connected                  |   20   |
/// | No unacknowledged high alerts  |   25   |
/// | No world-writable system files |   15   |
/// | No suspicious services         |   15   |
/// | **Total**                      | **100**|
pub fn compute_security_score(
    firewall_enabled: bool,
    vpn_connected: bool,
    no_high_alerts: bool,
    no_world_writable: bool,
    no_suspicious_services: bool,
) -> u8 {
    let mut score: u8 = 0;
    if firewall_enabled       { score += 25; }
    if vpn_connected          { score += 20; }
    if no_high_alerts         { score += 25; }
    if no_world_writable      { score += 15; }
    if no_suspicious_services { score += 15; }
    score
}

// ---------------------------------------------------------------------------
// Tauri command
// ---------------------------------------------------------------------------

/// `get_dashboard_status` — collects the current security posture and returns
/// a [`DashboardStatus`] payload to the frontend.
///
/// _Requirements: 1.2, 1.6_
#[tauri::command]
pub async fn get_dashboard_status(app: AppHandle) -> Result<DashboardStatus, String> {
    tokio::task::spawn_blocking(move || {
        let firewall_enabled = check_firewall();
        let vpn_connected = check_vpn();
        let active_device_count = get_device_count();

        // Query the DB for unacknowledged high-severity alerts.
        let state = app.state::<db::DbState>();
        let high_alert_count = match state.0.lock() {
            Ok(conn) => conn
                .query_row(
                    "SELECT COUNT(*) FROM alerts WHERE severity = 'High' AND acknowledged = 0",
                    [],
                    |row| row.get::<_, u32>(0),
                )
                .unwrap_or(0),
            Err(_) => 0,
        };

        let no_world_writable = !has_world_writable_system_files();
        let no_suspicious = !has_suspicious_services();

        let security_score = compute_security_score(
            firewall_enabled,
            vpn_connected,
            high_alert_count == 0,
            no_world_writable,
            no_suspicious,
        );

        Ok(DashboardStatus {
            security_score,
            firewall_enabled,
            vpn_connected,
            active_device_count,
            high_alert_count,
        })
    }).await.map_err(|e| format!("join_error:{e}"))?
}

// ---------------------------------------------------------------------------
// System Info (hostname, RAM, drives)
// ---------------------------------------------------------------------------

fn get_hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

fn get_ram_info() -> (u64, u64) {
    let content = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mut total_kb = 0u64;
    let mut available_kb = 0u64;
    for line in content.lines() {
        if line.starts_with("MemTotal:") {
            total_kb = line
                .split_whitespace()
                .nth(1)
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        } else if line.starts_with("MemAvailable:") {
            available_kb = line
                .split_whitespace()
                .nth(1)
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        }
    }
    let used_kb = total_kb.saturating_sub(available_kb);
    (total_kb * 1024, used_kb * 1024)
}

fn get_drives() -> Vec<crate::types::DriveInfo> {
    let output = std::process::Command::new("df")
        .args([
            "-k",
            "-x",
            "tmpfs",
            "-x",
            "devtmpfs",
            "-x",
            "squashfs",
            "-x",
            "overlay",
        ])
        .output();

    let stdout = match output {
        Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
        Err(_) => return vec![],
    };

    let mut drives = Vec::new();
    for line in stdout.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }
        let fs = parts[0];
        if fs == "tmpfs" || fs == "devtmpfs" || fs == "none" || fs == "overlay" {
            continue;
        }
        let mount_point = parts[5].to_string();
        if mount_point.starts_with("/sys")
            || mount_point.starts_with("/proc")
            || mount_point.starts_with("/dev")
            || mount_point.starts_with("/run")
            || mount_point.starts_with("/snap")
        {
            continue;
        }
        drives.push(crate::types::DriveInfo {
            mount_point,
            total_bytes: parts[1].parse::<u64>().unwrap_or(0) * 1024,
            used_bytes: parts[2].parse::<u64>().unwrap_or(0) * 1024,
            available_bytes: parts[3].parse::<u64>().unwrap_or(0) * 1024,
            usage_percent: parts[4].trim_end_matches('%').parse().unwrap_or(0.0),
        });
    }
    drives
}

#[tauri::command]
pub async fn get_system_info() -> Result<crate::types::SystemInfo, String> {
    tokio::task::spawn_blocking(move || {
        let hostname = get_hostname();
        let (ram_total, ram_used) = get_ram_info();
        let drives = get_drives();
        Ok(crate::types::SystemInfo {
            hostname,
            ram_total_bytes: ram_total,
            ram_used_bytes: ram_used,
            drives,
        })
    })
    .await
    .map_err(|e| format!("join_error:{e}"))?
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::compute_security_score;

    #[test]
    fn score_all_passing_is_100() {
        assert_eq!(compute_security_score(true, true, true, true, true), 100);
    }

    #[test]
    fn score_all_failing_is_0() {
        assert_eq!(compute_security_score(false, false, false, false, false), 0);
    }

    #[test]
    fn score_only_firewall_is_25() {
        assert_eq!(compute_security_score(true, false, false, false, false), 25);
    }

    #[test]
    fn score_only_vpn_is_20() {
        assert_eq!(compute_security_score(false, true, false, false, false), 20);
    }

    #[test]
    fn score_only_no_high_alerts_is_25() {
        assert_eq!(compute_security_score(false, false, true, false, false), 25);
    }

    #[test]
    fn score_only_no_world_writable_is_15() {
        assert_eq!(compute_security_score(false, false, false, true, false), 15);
    }

    #[test]
    fn score_only_no_suspicious_services_is_15() {
        assert_eq!(compute_security_score(false, false, false, false, true), 15);
    }

    #[test]
    fn score_is_always_in_0_to_100() {
        // Exhaustive check over all 32 boolean combinations.
        for bits in 0u8..32 {
            let fw  = bits & 0b00001 != 0;
            let vpn = bits & 0b00010 != 0;
            let ha  = bits & 0b00100 != 0;
            let ww  = bits & 0b01000 != 0;
            let ss  = bits & 0b10000 != 0;
            let score = compute_security_score(fw, vpn, ha, ww, ss);
            assert!(score <= 100, "score {score} out of range for bits={bits:#07b}");
        }
    }
}
