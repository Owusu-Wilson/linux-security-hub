use std::fs;
use std::process::Command;

use crate::types::{ProcessInfo, ServiceInfo};

// ---------------------------------------------------------------------------
// systemctl parsers
// ---------------------------------------------------------------------------

/// Parse a single line from `systemctl list-units --type=service --all --plain --no-legend`.
/// Format: UNIT LOAD ACTIVE SUB DESCRIPTION
pub fn parse_service_unit_line(line: &str) -> Option<(String, String, String, String, String)> {
    // Split on whitespace, description may contain spaces
    let mut parts = line.split_whitespace();
    let unit = parts.next()?.to_string();
    let load = parts.next()?.to_string();
    let active = parts.next()?.to_string();
    let sub = parts.next()?.to_string();
    let description = parts.collect::<Vec<_>>().join(" ");
    Some((unit, load, active, sub, description))
}

/// Build a HashSet of enabled service unit names from `systemctl list-unit-files`.
fn get_enabled_services() -> std::collections::HashSet<String> {
    let output = Command::new("systemctl")
        .args(["list-unit-files", "--type=service", "--state=enabled", "--no-legend", "--no-pager"])
        .output();

    match output {
        Ok(o) if o.status.success() => {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .filter_map(|line| {
                    let unit = line.split_whitespace().next()?;
                    Some(unit.to_string())
                })
                .collect()
        }
        _ => std::collections::HashSet::new(),
    }
}

/// Return all systemd services with their current state and startup status.
/// Deduplicates by unit name — `list-units` can emit the same unit more than
/// once (e.g. loaded instance + template stub).
#[tauri::command]
pub async fn get_services() -> Result<Vec<ServiceInfo>, String> {
    tokio::task::spawn_blocking(|| {
        let output = Command::new("systemctl")
            .args([
                "list-units",
                "--type=service",
                "--all",
                "--plain",
                "--no-legend",
                "--no-pager",
            ])
            .output()
            .map_err(|e| format!("io_error:{e}"))?;

        if !output.status.success() {
            return Err("tool_unavailable:systemctl".to_string());
        }

        let enabled = get_enabled_services();

        let text = String::from_utf8_lossy(&output.stdout);
        let mut seen = std::collections::HashSet::new();
        let mut services: Vec<ServiceInfo> = Vec::new();

        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Some((unit, load, active, sub, description)) = parse_service_unit_line(line) {
                // Skip bare template units (e.g. "getty@.service")
                if unit.ends_with("@.service") {
                    continue;
                }
                // Deduplicate by full unit name
                if !seen.insert(unit.clone()) {
                    continue;
                }
                // Strip the .service suffix for the display name
                let name = unit
                    .strip_suffix(".service")
                    .unwrap_or(&unit)
                    .to_string();
                let enabled = enabled.contains(&unit);
                services.push(ServiceInfo {
                    name,
                    description,
                    load_state: load,
                    active_state: active,
                    sub_state: sub,
                    enabled_at_startup: enabled,
                });
            }
        }

        Ok(services)
    }).await.map_err(|e| format!("join_error:{e}"))?
}

/// Enable or disable a service at startup via `systemctl enable/disable`.
/// Returns `Err("permission_denied")` if the command fails (typically needs sudo).
#[tauri::command]
pub async fn set_service_startup(name: String, enable: bool) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
    let action = if enable { "enable" } else { "disable" };
    let status = Command::new("systemctl")
        .args([action, &name])
        .status()
        .map_err(|e| format!("io_error:{e}"))?;

    if status.success() {
        Ok(())
    } else {
        Err("permission_denied".to_string())
    }
    }).await.map_err(|e| format!("join_error:{e}"))?
}

// ---------------------------------------------------------------------------
// /proc process parser
// ---------------------------------------------------------------------------

/// Suspicious process heuristics — names that are commonly associated with
/// crypto miners, reverse shells, or other malicious activity.
const SUSPICIOUS_NAMES: &[&str] = &[
    "xmrig", "minerd", "cpuminer", "cgminer", "bfgminer",
    "nc", "ncat", "netcat", "socat",
    "cryptonight", "stratum",
];

/// Return true if the process name or cmdline matches a suspicious pattern.
pub fn is_suspicious(name: &str, cmdline: &str) -> bool {
    let name_lower = name.to_lowercase();
    let cmd_lower = cmdline.to_lowercase();
    SUSPICIOUS_NAMES
        .iter()
        .any(|s| name_lower.contains(s) || cmd_lower.contains(s))
}

/// Read CPU time for a PID from `/proc/<pid>/stat`.
/// Returns total jiffies (utime + stime).
fn read_cpu_jiffies(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let parts: Vec<&str> = stat.split_whitespace().collect();
    // utime is field 14 (0-indexed 13), stime is field 15 (0-indexed 14)
    let utime: u64 = parts.get(13)?.parse().ok()?;
    let stime: u64 = parts.get(14)?.parse().ok()?;
    Some(utime + stime)
}

/// Read RSS memory in bytes from `/proc/<pid>/status`.
fn read_memory_rss(pid: u32) -> u64 {
    let status = match fs::read_to_string(format!("/proc/{pid}/status")) {
        Ok(s) => s,
        Err(_) => return 0,
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            // Value is in kB
            if let Ok(kb) = rest.trim().trim_end_matches(" kB").trim().parse::<u64>() {
                return kb * 1024;
            }
        }
    }
    0
}

/// Read the process name from `/proc/<pid>/comm`.
fn read_comm(pid: u32) -> String {
    fs::read_to_string(format!("/proc/{pid}/comm"))
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// Read the command line from `/proc/<pid>/cmdline` (NUL-separated args).
fn read_cmdline(pid: u32) -> String {
    fs::read(format!("/proc/{pid}/cmdline"))
        .map(|b| {
            b.split(|&c| c == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).to_string())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default()
}

/// Read system uptime in seconds from `/proc/uptime`.
fn system_uptime_secs() -> f64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse().ok()))
        .unwrap_or(1.0)
}

/// Read the system clock tick rate (CLK_TCK) — typically 100 on Linux.
fn clk_tck() -> f64 {
    // libc::sysconf(_SC_CLK_TCK) would be ideal but we avoid libc dep here.
    // 100 is correct for virtually all modern Linux systems.
    100.0
}

/// Iterate `/proc` and return a list of running processes.
#[tauri::command]
pub async fn get_processes() -> Result<Vec<ProcessInfo>, String> {
    tokio::task::spawn_blocking(|| {
    let uptime = system_uptime_secs();
    let ticks = clk_tck();

    let proc_dir = fs::read_dir("/proc").map_err(|e| format!("io_error:{e}"))?;
    let mut processes: Vec<ProcessInfo> = Vec::new();

    for entry in proc_dir.flatten() {
        let file_name = entry.file_name();
        let name_str = file_name.to_string_lossy();
        let pid: u32 = match name_str.parse() {
            Ok(p) => p,
            Err(_) => continue, // skip non-numeric entries
        };

        let comm = read_comm(pid);
        if comm.is_empty() {
            continue;
        }

        let cmdline = read_cmdline(pid);
        let memory_rss = read_memory_rss(pid);

        // Approximate CPU% = total_jiffies / (uptime * ticks) * 100
        let cpu_percent = read_cpu_jiffies(pid)
            .map(|j| (j as f64 / (uptime * ticks) * 100.0) as f32)
            .unwrap_or(0.0);

        let suspicious = is_suspicious(&comm, &cmdline);

        processes.push(ProcessInfo {
            pid,
            name: comm,
            cpu_percent,
            memory_rss,
            cmdline,
            suspicious,
        });
    }

    // Sort by CPU descending
    processes.sort_by(|a, b| b.cpu_percent.partial_cmp(&a.cpu_percent).unwrap_or(std::cmp::Ordering::Equal));

    Ok(processes)
    }).await.map_err(|e| format!("join_error:{e}"))?
}
