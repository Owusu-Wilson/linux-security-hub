use std::collections::HashSet;
use std::fs;
use std::process::Command;

use crate::types::{PermissionRisk, RiskType, SystemUser};

// ---------------------------------------------------------------------------
// /etc/passwd parser
// ---------------------------------------------------------------------------

/// Parse a single line from `/etc/passwd`.
/// Format: username:password:uid:gid:gecos:home:shell
pub fn parse_passwd_line(line: &str) -> Option<SystemUser> {
    let parts: Vec<&str> = line.split(':').collect();
    if parts.len() < 7 {
        return None;
    }
    let username = parts[0].to_string();
    let uid: u32 = parts[2].parse().ok()?;
    let gid: u32 = parts[3].parse().ok()?;
    let home_dir = parts[5].to_string();
    let shell = parts[6].to_string();

    // Non-login shells indicate system/service accounts (inactive for login purposes)
    let inactive = matches!(
        shell.as_str(),
        "/usr/sbin/nologin" | "/sbin/nologin" | "/bin/false" | "/usr/bin/false"
    );

    Some(SystemUser {
        username,
        uid,
        gid,
        home_dir,
        shell,
        is_admin: false, // filled in later
        inactive,
        last_login: None, // filled in later
    })
}

/// Parse `lastlog` output into a map of username → last-login string.
/// Lines look like:
/// ```text
/// Username         Port     From             Latest
/// root             pts/0    192.168.1.1      Wed Jan  1 00:00:00 +0000 2025
/// daemon                                     **Never logged in**
/// ```
pub fn parse_lastlog_output(output: &str) -> std::collections::HashMap<String, Option<String>> {
    let mut map = std::collections::HashMap::new();
    for line in output.lines().skip(1) {
        // username is the first whitespace-delimited token
        let mut parts = line.split_whitespace();
        let username = match parts.next() {
            Some(u) => u.to_string(),
            None => continue,
        };
        let rest: Vec<&str> = parts.collect();
        if rest.is_empty() || rest.join(" ").contains("Never logged in") {
            map.insert(username, None);
        } else {
            // Everything after the port and from fields is the date
            // Format: Port From Date... — we take everything from index 2 onward
            let date = if rest.len() >= 2 {
                rest[1..].join(" ")
            } else {
                rest.join(" ")
            };
            map.insert(username, Some(date));
        }
    }
    map
}

// ---------------------------------------------------------------------------
// Tauri commands
// ---------------------------------------------------------------------------

/// Return all system users parsed from `/etc/passwd`, enriched with admin
/// status (from `/etc/group` sudo/wheel membership) and last-login info
/// (from `lastlog`).
#[tauri::command]
pub async fn get_system_users() -> Result<Vec<SystemUser>, String> {
    tokio::task::spawn_blocking(|| {
    // 1. Parse /etc/passwd
    let passwd = fs::read_to_string("/etc/passwd").map_err(|e| format!("io_error:{e}"))?;
    let mut users: Vec<SystemUser> = passwd
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .filter_map(parse_passwd_line)
        .collect();

    // 2. Build admin set from /etc/group (sudo / wheel / admin groups)
    let mut admin_uids: HashSet<String> = HashSet::new();
    if let Ok(group_data) = fs::read_to_string("/etc/group") {
        for line in group_data.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() < 4 {
                continue;
            }
            let group_name = parts[0];
            if matches!(group_name, "sudo" | "wheel" | "admin") {
                for member in parts[3].split(',') {
                    let m = member.trim();
                    if !m.is_empty() {
                        admin_uids.insert(m.to_string());
                    }
                }
            }
        }
    }

    // 3. Run lastlog
    let lastlog_map = Command::new("lastlog")
        .output()
        .ok()
        .and_then(|o| {
            if o.status.success() {
                String::from_utf8(o.stdout).ok()
            } else {
                None
            }
        })
        .map(|out| parse_lastlog_output(&out))
        .unwrap_or_default();

    // 4. Enrich users
    for user in &mut users {
        user.is_admin = admin_uids.contains(&user.username);
        if let Some(entry) = lastlog_map.get(&user.username) {
            user.last_login = entry.clone();
        }
    }

    Ok(users)
    }).await.map_err(|e| format!("join_error:{e}"))?
}

// ---------------------------------------------------------------------------
// Permission audit
// ---------------------------------------------------------------------------

/// Parse a line from `find` output for world-writable files.
/// Each line is just a file path.
pub fn parse_world_writable_line(line: &str) -> Option<PermissionRisk> {
    let path = line.trim();
    if path.is_empty() {
        return None;
    }
    Some(PermissionRisk {
        path: path.to_string(),
        permissions: "o+w".to_string(),
        risk_type: RiskType::WorldWritable,
    })
}

/// Parse a line from `find` output for SUID/SGID files.
/// We use `find -printf "%m %p\n"` so each line is "mode path".
pub fn parse_suid_line(line: &str) -> Option<PermissionRisk> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    let (mode_str, path) = line.split_once(' ')?;
    let mode: u32 = u32::from_str_radix(mode_str, 8).ok()?;

    let risk_type = if mode & 0o4000 != 0 {
        RiskType::Suid
    } else if mode & 0o2000 != 0 {
        RiskType::Sgid
    } else {
        return None;
    };

    Some(PermissionRisk {
        path: path.to_string(),
        permissions: format!("{:04o}", mode),
        risk_type,
    })
}

/// Run `find` to locate world-writable and SUID/SGID files.
/// Returns a partial result even if some paths are inaccessible.
#[tauri::command]
pub async fn run_permission_audit() -> Result<Vec<PermissionRisk>, String> {
    tokio::task::spawn_blocking(|| {
    let mut risks: Vec<PermissionRisk> = Vec::new();

    // World-writable files (excluding symlinks)
    let ww_output = Command::new("find")
        .args(["/", "-xdev", "-perm", "-0002", "-not", "-type", "l", "-print"])
        .output();

    match ww_output {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if let Some(risk) = parse_world_writable_line(line) {
                    risks.push(risk);
                }
            }
        }
        Err(e) => return Err(format!("io_error:{e}")),
    }

    // SUID / SGID files
    let suid_output = Command::new("find")
        .args([
            "/",
            "-xdev",
            "(",
            "-perm",
            "-4000",
            "-o",
            "-perm",
            "-2000",
            ")",
            "-printf",
            "%m %p\n",
        ])
        .output();

    match suid_output {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if let Some(risk) = parse_suid_line(line) {
                    risks.push(risk);
                }
            }
        }
        Err(e) => return Err(format!("io_error:{e}")),
    }

    Ok(risks)
    }).await.map_err(|e| format!("join_error:{e}"))?
}
