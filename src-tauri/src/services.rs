use std::fs;

use crate::privileged_client;
use crate::types::{ProcessInfo, ServiceInfo};

// ---------------------------------------------------------------------------
// Service control (daemon allowlist only)
// ---------------------------------------------------------------------------

/// Return all systemd services with their current state and startup status.
/// The privileged helper reads systemd so process and unit visibility is
/// complete; callers only reach this data after authorization.
#[tauri::command]
pub async fn get_services() -> Result<Vec<ServiceInfo>, String> {
    let services = privileged_client::services()
        .await
        .map_err(|e| e.wire())?;
    Ok(services
        .into_iter()
        .map(|service| ServiceInfo {
            name: service.name,
            description: service.description,
            load_state: service.load_state,
            active_state: service.active_state,
            sub_state: service.sub_state,
            enabled_at_startup: service.enabled_at_startup,
        })
        .collect())
}

/// Enable or disable a service at startup. The daemon rejects any unit that is
/// not on the root-owned administrator allowlist.
#[tauri::command]
pub async fn set_service_startup(name: String, enable: bool) -> Result<(), String> {
    let observed = privileged_client::set_service_startup(name.clone(), enable)
        .await
        .map_err(|e| e.wire())?;
    if observed != enable {
        return Err(format!(
            "operation_failed:systemctl reported success but {name} is still {}",
            if observed { "enabled" } else { "disabled" }
        ));
    }
    Ok(())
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
