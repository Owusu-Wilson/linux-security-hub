//! VPN and WireGuard commands.
//!
//! System configuration, privileged NetworkManager actions, kill-switch rules,
//! WireGuard configuration generation and key handling all run in the
//! privileged helper. This module only maps typed daemon responses to the
//! existing frontend shapes, records informational log entries and emits UI
//! events.

use chrono::Utc;
use security_hub_protocol::{WireguardConfig, WireguardTelemetryInfo, VpnProfileInfo};
use tauri::{AppHandle, Emitter, Manager};
use uuid::Uuid;

use crate::db::{self, insert_log_event};
use crate::privileged_client;
use crate::types::{
    LogRecord, Severity, VpnProfile, VpnState, WireguardConfigInput, WireguardKeyPair,
    WireguardTelemetry,
};

fn map_state(state: &str) -> VpnState {
    match state {
        "connected" => VpnState::Connected,
        "connecting" => VpnState::Connecting,
        _ => VpnState::Disconnected,
    }
}

fn map_profile(profile: VpnProfileInfo) -> VpnProfile {
    VpnProfile {
        name: profile.name,
        vpn_type: profile.vpn_type,
        state: map_state(&profile.state),
        auto_connect: profile.auto_connect,
    }
}

fn to_protocol_config(config: WireguardConfigInput) -> WireguardConfig {
    WireguardConfig {
        private_key: config.private_key,
        local_ip_address: config.local_ip_address,
        dns_server: config.dns_server,
        peer_public_key: config.peer_public_key,
        peer_endpoint: config.peer_endpoint,
        allowed_ips: config.allowed_ips,
        interface_name: None,
    }
}

fn map_telemetry(row: WireguardTelemetryInfo) -> WireguardTelemetry {
    WireguardTelemetry {
        interface_name: row.interface_name,
        endpoint_ip: row.endpoint_ip,
        latest_handshake: row.latest_handshake,
        bytes_received: row.bytes_received,
        bytes_sent: row.bytes_sent,
    }
}

fn log_vpn_event(app: &AppHandle, description: &str) {
    let state = app.state::<db::DbState>();
    if let Ok(conn) = state.0.lock() {
        let record = LogRecord {
            id: Uuid::new_v4().to_string(),
            severity: Severity::Info,
            source_module: "vpn".to_string(),
            description: description.to_string(),
            timestamp: Utc::now().to_rfc3339(),
        };
        let _ = insert_log_event(&conn, &record);
    };
}

// ---------------------------------------------------------------------------
// NetworkManager VPN profiles
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn get_vpn_profiles() -> Result<Vec<VpnProfile>, String> {
    let profiles = privileged_client::vpn_profiles()
        .await
        .map_err(|e| e.wire())?;
    Ok(profiles.into_iter().map(map_profile).collect())
}

#[tauri::command]
pub async fn connect_vpn(app: AppHandle, name: String) -> Result<VpnProfile, String> {
    let profile = privileged_client::connect_vpn(name)
        .await
        .map(map_profile)
        .map_err(|e| e.wire())?;
    let _ = app.emit("vpn_state_changed", &profile);
    log_vpn_event(&app, &format!("VPN connected: {}", profile.name));
    Ok(profile)
}

#[tauri::command]
pub async fn disconnect_vpn(app: AppHandle, name: String) -> Result<VpnProfile, String> {
    let profile = privileged_client::disconnect_vpn(name)
        .await
        .map(map_profile)
        .map_err(|e| e.wire())?;
    let _ = app.emit("vpn_state_changed", &profile);
    log_vpn_event(&app, &format!("VPN disconnected: {}", profile.name));
    Ok(profile)
}

/// Enable or disable the application-owned kill-switch chain. Unrelated
/// firewall rules are preserved by the daemon.
#[tauri::command]
pub async fn set_kill_switch(app: AppHandle, enable: bool) -> Result<(), String> {
    privileged_client::set_kill_switch(enable)
        .await
        .map_err(|e| e.wire())?;
    log_vpn_event(
        &app,
        &format!("Kill switch {}", if enable { "enabled" } else { "disabled" }),
    );
    Ok(())
}

/// Toggle NetworkManager autoconnect on the selected connection. No
/// user-supplied unit files are created.
#[tauri::command]
pub async fn set_vpn_autoconnect(name: String, enable: bool) -> Result<(), String> {
    privileged_client::set_vpn_autoconnect(name, enable)
        .await
        .map_err(|e| e.wire())
}

// ---------------------------------------------------------------------------
// WireGuard
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn generate_wireguard_keys() -> Result<WireguardKeyPair, String> {
    let keys = privileged_client::generate_wireguard_keys()
        .await
        .map_err(|e| e.wire())?;
    Ok(WireguardKeyPair {
        private_key: keys.private_key,
        public_key: keys.public_key,
    })
}

#[tauri::command]
pub async fn write_wireguard_config(config: WireguardConfigInput) -> Result<(), String> {
    privileged_client::write_wireguard_config(to_protocol_config(config))
        .await
        .map_err(|e| e.wire())
}

#[tauri::command]
pub async fn wireguard_up(app: AppHandle, name: Option<String>) -> Result<(), String> {
    let interface = name.unwrap_or_else(|| "wg0".to_string());
    privileged_client::wireguard_up(Some(interface.clone()))
        .await
        .map_err(|e| e.wire())?;
    log_vpn_event(&app, &format!("WireGuard interface {interface} brought up"));
    let _ = app.emit(
        "vpn_state_changed",
        &VpnProfile {
            name: interface,
            vpn_type: "wireguard".to_string(),
            state: VpnState::Connected,
            auto_connect: false,
        },
    );
    Ok(())
}

#[tauri::command]
pub async fn wireguard_down(app: AppHandle, name: Option<String>) -> Result<(), String> {
    let interface = name.unwrap_or_else(|| "wg0".to_string());
    privileged_client::wireguard_down(Some(interface.clone()))
        .await
        .map_err(|e| e.wire())?;
    log_vpn_event(&app, &format!("WireGuard interface {interface} brought down"));
    let _ = app.emit(
        "vpn_state_changed",
        &VpnProfile {
            name: interface,
            vpn_type: "wireguard".to_string(),
            state: VpnState::Disconnected,
            auto_connect: false,
        },
    );
    Ok(())
}

#[tauri::command]
pub async fn get_wireguard_telemetry(
    name: Option<String>,
) -> Result<Vec<WireguardTelemetry>, String> {
    let rows = privileged_client::wireguard_telemetry(name)
        .await
        .map_err(|e| e.wire())?;
    Ok(rows.into_iter().map(map_telemetry).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(state: &str) -> VpnProfileInfo {
        VpnProfileInfo {
            name: "work".to_string(),
            vpn_type: "vpn".to_string(),
            state: state.to_string(),
            auto_connect: true,
            system_owned: true,
        }
    }

    #[test]
    fn daemon_states_map_to_ui_states() {
        assert!(matches!(map_state("connected"), VpnState::Connected));
        assert!(matches!(map_state("connecting"), VpnState::Connecting));
        assert!(matches!(map_state("disconnected"), VpnState::Disconnected));
        assert!(matches!(map_state("unexpected"), VpnState::Disconnected));
        let mapped = map_profile(profile("connected"));
        assert_eq!(mapped.name, "work");
        assert!(mapped.auto_connect);
    }

    #[test]
    fn wireguard_input_is_forwarded_without_interface_override() {
        let converted = to_protocol_config(WireguardConfigInput {
            private_key: "private".to_string(),
            local_ip_address: "10.0.0.2/32".to_string(),
            dns_server: Some("1.1.1.1".to_string()),
            peer_public_key: "public".to_string(),
            peer_endpoint: "vpn.example.com:51820".to_string(),
            allowed_ips: Some("0.0.0.0/0".to_string()),
        });
        assert_eq!(converted.interface_name, None);
        assert_eq!(converted.local_ip_address, "10.0.0.2/32");
        assert_eq!(converted.allowed_ips.as_deref(), Some("0.0.0.0/0"));
    }
}
