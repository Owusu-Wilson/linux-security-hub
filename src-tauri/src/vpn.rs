use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

use chrono::Utc;
use tauri::{AppHandle, Emitter, Manager};
use uuid::Uuid;

use crate::db::{self, insert_log_event};
use crate::types::{LogRecord, Severity, VpnProfile, VpnState, WireguardConfigInput, WireguardKeyPair, WireguardTelemetry};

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

// ===========================================================================
// WireGuard Module
// ===========================================================================
//
// All WireGuard operations use `wg` / `wg-quick` CLI tools.  Every Tauri
// command is async — the blocking OS calls are offloaded via
// tokio::task::spawn_blocking.

// ---------------------------------------------------------------------------
// A.  Key Management Utility
// ---------------------------------------------------------------------------

/// Generate a WireGuard private/public key pair.
///
/// Executes `wg genkey` then pipes the result to `wg pubkey`.
#[tauri::command]
pub async fn generate_wireguard_keys() -> Result<WireguardKeyPair, String> {
    tokio::task::spawn_blocking(|| {
        // 1. Generate private key
        let privkey_out = Command::new("wg")
            .arg("genkey")
            .output()
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    "tool_unavailable:wg".to_string()
                } else {
                    format!("io_error:wg genkey: {e}")
                }
            })?;

        if !privkey_out.status.success() {
            return Err("wg_genkey_failed".to_string());
        }

        let private_key = String::from_utf8_lossy(&privkey_out.stdout)
            .trim()
            .to_string();

        if private_key.is_empty() {
            return Err("wg_genkey_empty".to_string());
        }

        // 2. Derive public key from the private key
        let mut child = Command::new("wg")
            .arg("pubkey")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("io_error:wg pubkey spawn: {e}"))?;

        use std::io::Write;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(private_key.as_bytes())
                .map_err(|e| format!("io_error:wg pubkey write stdin: {e}"))?;
        }

        let pubkey_output = child
            .wait_with_output()
            .map_err(|e| format!("io_error:wg pubkey read: {e}"))?;

        if !pubkey_output.status.success() {
            return Err("wg_pubkey_failed".to_string());
        }

        let public_key = String::from_utf8_lossy(&pubkey_output.stdout)
            .trim()
            .to_string();

        if public_key.is_empty() {
            return Err("wg_pubkey_empty".to_string());
        }

        Ok(WireguardKeyPair {
            private_key,
            public_key,
        })
    })
    .await
    .map_err(|e| format!("join_error:{e}"))?
}

// ---------------------------------------------------------------------------
// B.  Dynamic Config Writer
// ---------------------------------------------------------------------------

const WG_CONFIG_DIR: &str = "/etc/wireguard";

/// Build the `wg0.conf` content string from a structured input.
fn render_wg_config(cfg: &WireguardConfigInput) -> String {
    let dns = cfg
        .dns_server
        .clone()
        .unwrap_or_else(|| "127.0.0.1".to_string());

    let allowed_ips = cfg
        .allowed_ips
        .clone()
        .unwrap_or_else(|| "0.0.0.0/0, ::/0".to_string());

    format!(
        "[Interface]\n\
         PrivateKey = {}\n\
         Address = {}\n\
         DNS = {dns}\n\n\
         [Peer]\n\
         PublicKey = {}\n\
         Endpoint = {}\n\
         AllowedIPs = {allowed_ips}\n",
        cfg.private_key, cfg.local_ip_address, cfg.peer_public_key, cfg.peer_endpoint,
    )
}

/// Write a WireGuard configuration to `/etc/wireguard/wg0.conf`.
///
/// Uses `pkexec` for elevation when direct write fails (same pattern as
/// the DNS-block module).
#[tauri::command]
pub async fn write_wireguard_config(config: WireguardConfigInput) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        let content = render_wg_config(&config);

        // Ensure the config directory exists
        let _ = std::fs::create_dir_all(WG_CONFIG_DIR);

        let path = format!("{WG_CONFIG_DIR}/wg0.conf");

        // Try direct write first
        match std::fs::write(&path, &content) {
            Ok(()) => {
                // Restrict permissions — WireGuard refuses to read a world-readable key file
                let _ = std::fs::set_permissions(
                    &path,
                    std::fs::Permissions::from_mode(0o600),
                );
                Ok(())
            }
            Err(_) => {
                // Fallback: write via pkexec
                let temp = std::env::temp_dir().join(format!("wg-tmp-{}.conf", std::process::id()));
                std::fs::write(&temp, &content)
                    .map_err(|e| format!("io_error:temp_write: {e}"))?;

                let status = Command::new("pkexec")
                    .args([
                        "sh",
                        "-c",
                        &format!(
                            "cp {} {} && chmod 600 {}",
                            temp.to_str().unwrap_or(""),
                            path,
                            path,
                        ),
                    ])
                    .status()
                    .map_err(|e| format!("pkexec_not_found: {e}"))?;

                let _ = std::fs::remove_file(&temp);

                if status.success() {
                    Ok(())
                } else {
                    Err("permission_denied: root access required to write /etc/wireguard/wg0.conf".to_string())
                }
            }
        }
    })
    .await
    .map_err(|e| format!("join_error:{e}"))?
}

// ---------------------------------------------------------------------------
// C.  Lifecycle Controller (Up / Down)
// ---------------------------------------------------------------------------

/// Bring the `wg0` interface up via `wg-quick up wg0`.
///
/// The config file at `/etc/wireguard/wg0.conf` must already exist (use
/// `write_wireguard_config` first).
#[tauri::command]
pub async fn wireguard_up(app: AppHandle, name: Option<String>) -> Result<(), String> {
    let iface = name.unwrap_or_else(|| "wg0".to_string());

    tokio::task::spawn_blocking(move || {
        // Check that the config file exists before attempting
        let conf_path = format!("{WG_CONFIG_DIR}/{iface}.conf");
        if !std::path::Path::new(&conf_path).exists() {
            return Err(format!("config_not_found:{conf_path}"));
        }

        // Verify wg-quick is installed
        if Command::new("which")
            .arg("wg-quick")
            .output()
            .map(|o| !o.status.success())
            .unwrap_or(true)
        {
            return Err("tool_unavailable:wg-quick".to_string());
        }

        let status = Command::new("wg-quick")
            .args(["up", &iface])
            .status()
            .map_err(|e| format!("io_error:wg-quick: {e}"))?;

        if !status.success() {
            return Err(format!("wg_quick_up_failed:{iface}"));
        }

        log_vpn_event(&app, &format!("WireGuard interface {iface} brought up"));
        let _ = app.emit("vpn_state_changed", &VpnProfile {
            name: iface.clone(),
            vpn_type: "wireguard".to_string(),
            state: VpnState::Connected,
            auto_connect: false,
        });

        Ok(())
    })
    .await
    .map_err(|e| format!("join_error:{e}"))?
}

/// Bring the `wg0` interface down via `wg-quick down wg0`.
///
/// Routing tables are restored by `wg-quick` automatically.
#[tauri::command]
pub async fn wireguard_down(app: AppHandle, name: Option<String>) -> Result<(), String> {
    let iface = name.unwrap_or_else(|| "wg0".to_string());

    tokio::task::spawn_blocking(move || {
        if Command::new("which")
            .arg("wg-quick")
            .output()
            .map(|o| !o.status.success())
            .unwrap_or(true)
        {
            return Err("tool_unavailable:wg-quick".to_string());
        }

        let status = Command::new("wg-quick")
            .args(["down", &iface])
            .status()
            .map_err(|e| format!("io_error:wg-quick: {e}"))?;

        if !status.success() {
            return Err(format!("wg_quick_down_failed:{iface}"));
        }

        log_vpn_event(&app, &format!("WireGuard interface {iface} brought down"));
        let _ = app.emit("vpn_state_changed", &VpnProfile {
            name: iface.clone(),
            vpn_type: "wireguard".to_string(),
            state: VpnState::Disconnected,
            auto_connect: false,
        });

        Ok(())
    })
    .await
    .map_err(|e| format!("join_error:{e}"))?
}

// ---------------------------------------------------------------------------
// D.  Connection & Telemetry Parser
// ---------------------------------------------------------------------------

/// Parse a tab-separated `wg show <iface> dump` line.
///
/// Dump format (tab-separated, one line per peer):
///   interface  public-key  endpoint  allowed-ips  latest-handshake  rx  tx
///
/// Columns (0-indexed):
///   0  interface_name
///   1  public_key (peer, unused here)
///   2  endpoint   (ip:port or "(none)")
///   3  allowed_ips
///   4  latest_handshake (Unix epoch seconds, or 0)
///   5  bytes_rx
///   6  bytes_tx
pub fn parse_wg_dump_line(line: &str) -> Option<WireguardTelemetry> {
    let cols: Vec<&str> = line.split('\t').collect();
    if cols.len() < 7 {
        return None;
    }

    let interface_name = cols[0].to_string();

    let endpoint_ip = match cols[2].trim() {
        "(none)" | "" => None,
        ep => {
            // Extract IP portion before the port
            let without_port = if let Some(colon_pos) = ep.rfind(':') {
                // IPv6 addresses may contain colons — strip the last colon+port
                let candidate = &ep[..colon_pos];
                // If the original had brackets, keep them; otherwise return as is
                if candidate.starts_with('[') && candidate.ends_with(']') {
                    &candidate[1..candidate.len() - 1]
                } else {
                    candidate
                }
            } else {
                ep
            };
            let trimmed = without_port.trim();
            if trimmed.is_empty() || trimmed == "(none)" {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
    };

    let latest_handshake = cols[4]
        .parse::<i64>()
        .ok()
        .filter(|&ts| ts > 0)
        .and_then(|epoch| {
            use chrono::TimeZone;
            chrono::Utc
                .timestamp_opt(epoch, 0)
                .single()
                .map(|dt| dt.to_rfc3339())
        });

    let bytes_received = cols[5].parse::<u64>().unwrap_or(0);
    let bytes_sent = cols[6].parse::<u64>().unwrap_or(0);

    Some(WireguardTelemetry {
        interface_name,
        endpoint_ip,
        latest_handshake,
        bytes_received,
        bytes_sent,
    })
}

/// Read live WireGuard tunnel telemetry for a given interface.
///
/// Executes `wg show <iface> dump` and parses every peer line, returning the
/// peer with the most recent handshake (primary peer).
#[tauri::command]
pub async fn get_wireguard_telemetry(
    name: Option<String>,
) -> Result<Vec<WireguardTelemetry>, String> {
    let iface = name.unwrap_or_else(|| "wg0".to_string());

    tokio::task::spawn_blocking(move || {
        if Command::new("which")
            .arg("wg")
            .output()
            .map(|o| !o.status.success())
            .unwrap_or(true)
        {
            return Err("tool_unavailable:wg".to_string());
        }

        let output = Command::new("wg")
            .args(["show", &iface, "dump"])
            .output()
            .map_err(|e| format!("io_error:wg show: {e}"))?;

        if !output.status.success() {
            // Interface may not exist — return empty vec instead of erroring
            return Ok(Vec::new());
        }

        let text = String::from_utf8_lossy(&output.stdout);
        let telemetry: Vec<WireguardTelemetry> = text
            .lines()
            .filter_map(parse_wg_dump_line)
            .collect();

        Ok(telemetry)
    })
    .await
    .map_err(|e| format!("join_error:{e}"))?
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

    // ── WireGuard telemetry parser ──────────────────────────────────────────

    #[test]
    fn test_parse_wg_dump_full() {
        let line = "wg0\tabcdef123456=\t203.0.113.5:51820\t0.0.0.0/0\t1728000000\t1048576\t524288";
        let t = parse_wg_dump_line(line).unwrap();
        assert_eq!(t.interface_name, "wg0");
        assert_eq!(t.endpoint_ip.as_deref(), Some("203.0.113.5"));
        assert!(t.latest_handshake.is_some());
        assert_eq!(t.bytes_received, 1048576);
        assert_eq!(t.bytes_sent, 524288);
    }

    #[test]
    fn test_parse_wg_dump_no_handshake() {
        let line = "wg0\tabcdef=\t203.0.113.5:51820\t0.0.0.0/0\t0\t0\t0";
        let t = parse_wg_dump_line(line).unwrap();
        assert!(t.latest_handshake.is_none());
        assert_eq!(t.bytes_received, 0);
        assert_eq!(t.bytes_sent, 0);
    }

    #[test]
    fn test_parse_wg_dump_no_endpoint() {
        let line = "wg0\tabcdef=\t(none)\t0.0.0.0/0\t0\t0\t0";
        let t = parse_wg_dump_line(line).unwrap();
        assert!(t.endpoint_ip.is_none());
    }

    #[test]
    fn test_parse_wg_dump_too_few_cols() {
        assert!(parse_wg_dump_line("wg0\tabc\t12").is_none());
    }

    #[test]
    fn test_parse_wg_dump_ipv6_endpoint() {
        let line = "wg0\tabcdef=\t[2001:db8::1]:51820\t::/0\t1728000000\t100\t200";
        let t = parse_wg_dump_line(line).unwrap();
        assert_eq!(t.endpoint_ip.as_deref(), Some("2001:db8::1"));
    }

    #[test]
    fn test_parse_wg_dump_empty_ep_field() {
        let line = "wg0\tabcdef=\t\t0.0.0.0/0\t0\t0\t0";
        let t = parse_wg_dump_line(line).unwrap();
        assert!(t.endpoint_ip.is_none());
    }

    #[test]
    fn test_render_wg_config_defaults() {
        let cfg = WireguardConfigInput {
            private_key: "kFakePrivateKey=".into(),
            local_ip_address: "10.0.0.2/32".into(),
            dns_server: None,
            peer_public_key: "kFakePublicKey=".into(),
            peer_endpoint: "vpn.example.com:51820".into(),
            allowed_ips: None,
        };
        let rendered = render_wg_config(&cfg);
        assert!(rendered.contains("DNS = 127.0.0.1"));
        assert!(rendered.contains("AllowedIPs = 0.0.0.0/0, ::/0"));
        assert!(rendered.contains("kFakePrivateKey="));
        assert!(rendered.contains("kFakePublicKey="));
    }

    #[test]
    fn test_render_wg_config_custom_dns() {
        let cfg = WireguardConfigInput {
            private_key: "kPriv=".into(),
            local_ip_address: "10.0.0.3/24".into(),
            dns_server: Some("127.0.0.1".into()),
            peer_public_key: "kPub=".into(),
            peer_endpoint: "1.2.3.4:51820".into(),
            allowed_ips: Some("10.0.0.0/8".into()),
        };
        let rendered = render_wg_config(&cfg);
        assert!(rendered.contains("DNS = 127.0.0.1"));
        assert!(rendered.contains("AllowedIPs = 10.0.0.0/8"));
    }
}
