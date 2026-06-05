use std::fs;
use std::path::PathBuf;
use std::process::Command;

use chrono::Utc;
use tauri::{AppHandle, Emitter, Manager};
use uuid::Uuid;

use crate::db::{self, insert_log_event};
use crate::types::{LogRecord, Severity, VpnProfile, VpnState};

// ---------------------------------------------------------------------------
// nmcli parser
// ---------------------------------------------------------------------------

/// Parse a single line from `nmcli -t -f NAME,TYPE,STATE connection show`.
/// Format: name:type:state
pub fn parse_nmcli_line(line: &str) -> Option<VpnProfile> {
    let parts: Vec<&str> = line.splitn(3, ':').collect();
    if parts.len() < 3 {
        return None;
    }
    let name = parts[0].to_string();
    let vpn_type = parts[1].to_string();
    let state = match parts[2].trim() {
        "activated" => VpnState::Connected,
        "activating" => VpnState::Connecting,
        _ => VpnState::Disconnected,
    };
    Some(VpnProfile {
        name,
        vpn_type,
        state,
        auto_connect: false, // filled in separately
    })
}

// ---------------------------------------------------------------------------
// Auto-connect unit file helpers
// ---------------------------------------------------------------------------

fn autoconnect_unit_dir() -> PathBuf {
    dirs_next::home_dir()
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join(".config/systemd/user")
}

/// Return the path for the auto-connect unit file for a given VPN profile name.
pub fn autoconnect_unit_path(name: &str) -> PathBuf {
    autoconnect_unit_dir().join(format!("lsc-vpn-{name}.service"))
}

fn write_autoconnect_unit(name: &str) -> Result<(), String> {
    let dir = autoconnect_unit_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("io_error:{e}"))?;
    let content = format!(
        "[Unit]\nDescription=LSC auto-connect VPN {name}\nAfter=network-online.target\n\n\
         [Service]\nType=oneshot\nExecStart=/usr/bin/nmcli connection up {name}\n\n\
         [Install]\nWantedBy=default.target\n"
    );
    fs::write(autoconnect_unit_path(name), content).map_err(|e| format!("io_error:{e}"))
}

fn remove_autoconnect_unit(name: &str) -> Result<(), String> {
    let path = autoconnect_unit_path(name);
    if path.exists() {
        fs::remove_file(&path).map_err(|e| format!("io_error:{e}"))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Kill-switch state persistence
// ---------------------------------------------------------------------------

fn kill_switch_path(app: &AppHandle) -> PathBuf {
    app.path()
        .app_data_dir()
        .expect("app data dir")
        .join("kill_switch.json")
}

fn read_kill_switch(app: &AppHandle) -> bool {
    fs::read_to_string(kill_switch_path(app))
        .ok()
        .and_then(|s| serde_json::from_str::<bool>(&s).ok())
        .unwrap_or(false)
}

fn write_kill_switch(app: &AppHandle, enabled: bool) -> Result<(), String> {
    let path = kill_switch_path(app);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("io_error:{e}"))?;
    }
    fs::write(&path, serde_json::to_string(&enabled).unwrap())
        .map_err(|e| format!("io_error:{e}"))
}

// ---------------------------------------------------------------------------
// Tauri commands
// ---------------------------------------------------------------------------

/// List all NetworkManager connections, returning VPN-type profiles plus any
/// active non-VPN connections that look like VPN tunnels.
#[tauri::command]
pub async fn get_vpn_profiles() -> Result<Vec<VpnProfile>, String> {
    tokio::task::spawn_blocking(|| {
    let output = Command::new("nmcli")
        .args(["-t", "-f", "NAME,TYPE,STATE", "connection", "show"])
        .output()
        .map_err(|_| "tool_unavailable:nmcli".to_string())?;

    if !output.status.success() {
        return Err("tool_unavailable:nmcli".to_string());
    }

    let text = String::from_utf8_lossy(&output.stdout);
    let profiles: Vec<VpnProfile> = text
        .lines()
        .filter_map(parse_nmcli_line)
        .filter(|p| {
            // Only show VPN-type connections
            p.vpn_type.contains("vpn")
                || p.vpn_type.contains("wireguard")
                || p.vpn_type.contains("openvpn")
        })
        .collect();

    Ok(profiles)
    }).await.map_err(|e| format!("join_error:{e}"))?
}

/// Bring up a VPN connection by name, emit `vpn_state_changed`, log to DB.
#[tauri::command]
pub async fn connect_vpn(app: AppHandle, name: String) -> Result<VpnProfile, String> {
    tokio::task::spawn_blocking(move || {
    let status = Command::new("nmcli")
        .args(["connection", "up", &name])
        .status()
        .map_err(|_| "tool_unavailable:nmcli".to_string())?;

    if !status.success() {
        return Err(format!("connection_failed:{name}"));
    }

    let profile = VpnProfile {
        name: name.clone(),
        vpn_type: "vpn".to_string(),
        state: VpnState::Connected,
        auto_connect: false,
    };

    let _ = app.emit("vpn_state_changed", &profile);
    log_vpn_event(&app, &format!("VPN connected: {name}"));

    Ok(profile)
    }).await.map_err(|e| format!("join_error:{e}"))?
}

/// Bring down a VPN connection by name, emit `vpn_state_changed`, log to DB.
#[tauri::command]
pub async fn disconnect_vpn(app: AppHandle, name: String) -> Result<VpnProfile, String> {
    tokio::task::spawn_blocking(move || {
    let status = Command::new("nmcli")
        .args(["connection", "down", &name])
        .status()
        .map_err(|_| "tool_unavailable:nmcli".to_string())?;

    if !status.success() {
        return Err(format!("disconnect_failed:{name}"));
    }

    let profile = VpnProfile {
        name: name.clone(),
        vpn_type: "vpn".to_string(),
        state: VpnState::Disconnected,
        auto_connect: false,
    };

    let _ = app.emit("vpn_state_changed", &profile);
    log_vpn_event(&app, &format!("VPN disconnected: {name}"));

    Ok(profile)
    }).await.map_err(|e| format!("join_error:{e}"))?
}

/// Enable or disable the kill switch (VPN-only traffic via ufw rules).
/// Persists state to app data directory.
#[tauri::command]
pub async fn set_kill_switch(app: AppHandle, enable: bool) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
    if enable {
        // Block all outbound traffic except through tun/wg interfaces
        let _ = Command::new("ufw").args(["--force", "reset"]).status();
        let _ = Command::new("ufw").args(["default", "deny", "outgoing"]).status();
        let _ = Command::new("ufw").args(["default", "deny", "incoming"]).status();
        let _ = Command::new("ufw").args(["allow", "out", "on", "tun0"]).status();
        let _ = Command::new("ufw").args(["allow", "out", "on", "wg0"]).status();
        let _ = Command::new("ufw").args(["--force", "enable"]).status();
    } else {
        // Restore permissive defaults
        let _ = Command::new("ufw").args(["default", "allow", "outgoing"]).status();
        let _ = Command::new("ufw").args(["default", "deny", "incoming"]).status();
    }

    write_kill_switch(&app, enable)?;
    log_vpn_event(
        &app,
        &format!("Kill switch {}", if enable { "enabled" } else { "disabled" }),
    );
    Ok(())
    }).await.map_err(|e| format!("join_error:{e}"))?
}

/// Write or remove a systemd user service unit for auto-connecting a VPN profile.
#[tauri::command]
pub async fn set_vpn_autoconnect(name: String, enable: bool) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
    if enable {
        write_autoconnect_unit(&name)
    } else {
        remove_autoconnect_unit(&name)
    }
    }).await.map_err(|e| format!("join_error:{e}"))?
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn log_vpn_event(app: &AppHandle, description: &str) {
    let state = app.state::<db::DbState>();
    let lock_result = state.0.lock();
    if let Ok(conn) = lock_result {
        let record = LogRecord {
            id: Uuid::new_v4().to_string(),
            severity: Severity::Info,
            source_module: "vpn".to_string(),
            description: description.to_string(),
            timestamp: Utc::now().to_rfc3339(),
        };
        let _ = insert_log_event(&conn, &record);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_nmcli_connected() {
        let line = "work-vpn:vpn:activated";
        let p = parse_nmcli_line(line).unwrap();
        assert_eq!(p.name, "work-vpn");
        assert_eq!(p.vpn_type, "vpn");
        assert!(matches!(p.state, VpnState::Connected));
    }

    #[test]
    fn test_parse_nmcli_disconnected() {
        let line = "home-wg:wireguard:";
        let p = parse_nmcli_line(line).unwrap();
        assert!(matches!(p.state, VpnState::Disconnected));
    }

    #[test]
    fn test_parse_nmcli_connecting() {
        let line = "office:vpn:activating";
        let p = parse_nmcli_line(line).unwrap();
        assert!(matches!(p.state, VpnState::Connecting));
    }

    #[test]
    fn test_parse_nmcli_too_few_fields() {
        assert!(parse_nmcli_line("only-one-field").is_none());
    }

    #[test]
    fn test_autoconnect_unit_path_contains_name() {
        let path = autoconnect_unit_path("my-vpn");
        assert!(path.to_string_lossy().contains("lsc-vpn-my-vpn.service"));
    }
}
