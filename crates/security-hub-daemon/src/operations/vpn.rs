//! VPN, kill-switch and WireGuard operations.
//!
//! All identifiers are validated against the actual NetworkManager profile list
//! before use. WireGuard configuration is rendered server-side and the daemon
//! never executes `PreUp`/`PostUp`/`PreDown`/`PostDown` hooks.

use super::DaemonContext;
use security_hub_protocol::{
    validate_allowed_ips, validate_connection_name, validate_endpoint, validate_interface_name,
    validate_ip_cidr, validate_wg_key, Ack, ProtocolError, VpnProfileInfo, WireguardConfig,
    WireguardKeys, WireguardTelemetryInfo,
};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_INTERFACE: &str = "wg0";
const KILLSWITCH_CHAIN: &str = "LSH_KILLSWITCH";
const SYSTEM_CONNECTIONS_DIR: &str = "/etc/NetworkManager/system-connections";

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/// Parse one escaped `nmcli -t` line with four fields.
pub fn parse_nmcli_line(line: &str) -> Option<VpnProfileInfo> {
    let parts: Vec<&str> = line.splitn(4, ':').collect();
    if parts.len() < 4 {
        return None;
    }
    let name = parts[0].replace("\\:", ":").replace("\\\\", "\\");
    let vpn_type = parts[1].to_string();
    let state = match parts[2].trim() {
        "activated" => "connected",
        "activating" => "connecting",
        _ => "disconnected",
    }
    .to_string();
    let auto_connect = parts[3].trim() == "yes";
    Some(VpnProfileInfo {
        system_owned: is_system_connection(&name),
        name,
        vpn_type,
        state,
        auto_connect,
    })
}

pub fn is_vpn_type(vpn_type: &str) -> bool {
    let vpn_type = vpn_type.to_ascii_lowercase();
    vpn_type.contains("vpn") || vpn_type.contains("wireguard") || vpn_type.contains("openvpn")
}

fn is_system_connection(name: &str) -> bool {
    let Ok(entries) = fs::read_dir(SYSTEM_CONNECTIONS_DIR) else {
        return false;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let file_name = file_name.to_string_lossy();
        if file_name == format!("{name}.nmconnection") {
            return true;
        }
    }
    false
}

fn list_all_profiles(ctx: &DaemonContext) -> Result<Vec<VpnProfileInfo>, ProtocolError> {
    let nmcli = ctx.nmcli()?;
    let output = ctx.runner.run(
        nmcli,
        &[
            "-t",
            "-f",
            "NAME,TYPE,STATE,AUTOCONNECT",
            "connection",
            "show",
        ],
        None,
    )?;
    if !output.success {
        return Err(ProtocolError::OperationFailed(format!(
            "could not list NetworkManager connections: {}",
            output.failure_detail()
        )));
    }
    Ok(output.stdout.lines().filter_map(parse_nmcli_line).collect())
}

pub fn profiles(ctx: &DaemonContext) -> Result<Vec<VpnProfileInfo>, ProtocolError> {
    Ok(list_all_profiles(ctx)?
        .into_iter()
        .filter(|profile| is_vpn_type(&profile.vpn_type))
        .collect())
}

fn require_profile(ctx: &DaemonContext, name: &str) -> Result<VpnProfileInfo, ProtocolError> {
    validate_connection_name(name)?;
    list_all_profiles(ctx)?
        .into_iter()
        .find(|profile| profile.name == name && is_vpn_type(&profile.vpn_type))
        .ok_or_else(|| {
            ProtocolError::InvalidInput(format!("no approved VPN connection named {name:?}"))
        })
}

fn profile_after(
    ctx: &DaemonContext,
    name: &str,
    fallback_state: &str,
) -> Result<VpnProfileInfo, ProtocolError> {
    Ok(list_all_profiles(ctx)?
        .into_iter()
        .find(|profile| profile.name == name)
        .unwrap_or_else(|| VpnProfileInfo {
            name: name.to_string(),
            vpn_type: "vpn".to_string(),
            state: fallback_state.to_string(),
            auto_connect: false,
            system_owned: is_system_connection(name),
        }))
}

pub fn connect(ctx: &DaemonContext, name: &str) -> Result<VpnProfileInfo, ProtocolError> {
    require_profile(ctx, name)?;
    let nmcli = ctx.nmcli()?;
    let output = ctx.runner.run(nmcli, &["connection", "up", name], None)?;
    if !output.success {
        return Err(ProtocolError::OperationFailed(format!(
            "VPN connection {name:?} failed: {}",
            output.failure_detail()
        )));
    }
    profile_after(ctx, name, "connected")
}

pub fn disconnect(ctx: &DaemonContext, name: &str) -> Result<VpnProfileInfo, ProtocolError> {
    require_profile(ctx, name)?;
    let nmcli = ctx.nmcli()?;
    let output = ctx.runner.run(nmcli, &["connection", "down", name], None)?;
    if !output.success {
        return Err(ProtocolError::OperationFailed(format!(
            "VPN disconnection {name:?} failed: {}",
            output.failure_detail()
        )));
    }
    profile_after(ctx, name, "disconnected")
}

pub fn set_autoconnect(
    ctx: &DaemonContext,
    name: &str,
    enabled: bool,
) -> Result<Ack, ProtocolError> {
    require_profile(ctx, name)?;
    let nmcli = ctx.nmcli()?;
    let value = if enabled { "yes" } else { "no" };
    let output = ctx.runner.run(
        nmcli,
        &[
            "connection",
            "modify",
            name,
            "connection.autoconnect",
            value,
        ],
        None,
    )?;
    if !output.success {
        return Err(ProtocolError::OperationFailed(format!(
            "could not update autoconnect for {name:?}: {}",
            output.failure_detail()
        )));
    }
    Ok(Ack {
        message: format!(
            "autoconnect {} for {name}",
            if enabled { "enabled" } else { "disabled" }
        ),
    })
}

// ---------------------------------------------------------------------------
// Kill switch (application-owned iptables chain)
// ---------------------------------------------------------------------------

fn run_iptables(
    ctx: &DaemonContext,
    args: &[&str],
    allow_failure: bool,
) -> Result<bool, ProtocolError> {
    let iptables =
        ctx.tools.iptables.as_deref().ok_or_else(|| {
            ProtocolError::ToolUnavailable("iptables is not installed".to_string())
        })?;
    let output = ctx.runner.run(iptables, args, None)?;
    if output.success {
        Ok(true)
    } else if allow_failure {
        Ok(false)
    } else {
        Err(ProtocolError::OperationFailed(format!(
            "iptables {} failed: {}",
            args.first().copied().unwrap_or(""),
            output.failure_detail()
        )))
    }
}

fn chain_exists(ctx: &DaemonContext) -> Result<bool, ProtocolError> {
    Ok(run_iptables(
        ctx,
        &["-w", "-L", KILLSWITCH_CHAIN, "-n"],
        true,
    )?)
}

fn jump_exists(ctx: &DaemonContext) -> Result<bool, ProtocolError> {
    Ok(run_iptables(
        ctx,
        &["-w", "-C", "OUTPUT", "-j", KILLSWITCH_CHAIN],
        true,
    )?)
}

pub fn set_kill_switch(ctx: &DaemonContext, enabled: bool) -> Result<Ack, ProtocolError> {
    if enabled {
        if !chain_exists(ctx)? {
            run_iptables(ctx, &["-w", "-N", KILLSWITCH_CHAIN], false)?;
        }
        run_iptables(ctx, &["-w", "-F", KILLSWITCH_CHAIN], false)?;
        for rule in [
            vec!["-A", KILLSWITCH_CHAIN, "-o", "lo", "-j", "ACCEPT"],
            vec!["-A", KILLSWITCH_CHAIN, "-o", "tun+", "-j", "ACCEPT"],
            vec!["-A", KILLSWITCH_CHAIN, "-o", "wg+", "-j", "ACCEPT"],
            vec![
                "-A",
                KILLSWITCH_CHAIN,
                "-m",
                "conntrack",
                "--ctstate",
                "ESTABLISHED,RELATED",
                "-j",
                "ACCEPT",
            ],
            vec!["-A", KILLSWITCH_CHAIN, "-j", "DROP"],
        ] {
            let mut args = vec!["-w"];
            args.extend(rule);
            run_iptables(ctx, &args, false)?;
        }
        if !jump_exists(ctx)? {
            run_iptables(
                ctx,
                &["-w", "-I", "OUTPUT", "1", "-j", KILLSWITCH_CHAIN],
                false,
            )?;
        }
        persist_killswitch(ctx, true)?;
        Ok(Ack {
            message: "kill switch enabled with application-owned rules".to_string(),
        })
    } else {
        // Remove only our jump and chain; unrelated firewall policy is untouched.
        if jump_exists(ctx)? {
            run_iptables(ctx, &["-w", "-D", "OUTPUT", "-j", KILLSWITCH_CHAIN], false)?;
        }
        if chain_exists(ctx)? {
            run_iptables(ctx, &["-w", "-F", KILLSWITCH_CHAIN], false)?;
            run_iptables(ctx, &["-w", "-X", KILLSWITCH_CHAIN], false)?;
        }
        persist_killswitch(ctx, false)?;
        Ok(Ack {
            message: "kill switch disabled; unrelated rules preserved".to_string(),
        })
    }
}

fn persist_killswitch(ctx: &DaemonContext, enabled: bool) -> Result<(), ProtocolError> {
    if !ctx.state_dir.exists() {
        fs::create_dir_all(&ctx.state_dir).map_err(|e| {
            ProtocolError::OperationFailed(format!("cannot create state directory: {e}"))
        })?;
        fs::set_permissions(&ctx.state_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            ProtocolError::OperationFailed(format!("cannot set state directory mode: {e}"))
        })?;
    }
    let path = ctx.state_dir.join("killswitch");
    let tmp = ctx.state_dir.join(format!(
        ".killswitch.tmp-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| {
            ProtocolError::OperationFailed(format!("cannot write kill-switch state: {e}"))
        })?;
    file.write_all(if enabled { b"1" } else { b"0" })
        .and_then(|_| file.sync_all())
        .map_err(|e| {
            ProtocolError::OperationFailed(format!("cannot write kill-switch state: {e}"))
        })?;
    drop(file);
    fs::rename(&tmp, &path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        ProtocolError::OperationFailed(format!("cannot install kill-switch state: {e}"))
    })?;
    Ok(())
}

// ---------------------------------------------------------------------------
// WireGuard
// ---------------------------------------------------------------------------

pub struct RenderedWireguard {
    pub interface: String,
    pub content: String,
}

pub fn render_config(config: &WireguardConfig) -> Result<RenderedWireguard, ProtocolError> {
    let interface = config
        .interface_name
        .clone()
        .unwrap_or_else(|| DEFAULT_INTERFACE.to_string());
    validate_interface_name(&interface)?;

    if !validate_wg_key(&config.private_key) {
        return Err(ProtocolError::InvalidInput(
            "invalid WireGuard private key".to_string(),
        ));
    }
    if !validate_wg_key(&config.peer_public_key) {
        return Err(ProtocolError::InvalidInput(
            "invalid WireGuard peer public key".to_string(),
        ));
    }
    if !validate_ip_cidr(&config.local_ip_address) {
        return Err(ProtocolError::InvalidInput(
            "invalid WireGuard interface address".to_string(),
        ));
    }
    if !validate_endpoint(&config.peer_endpoint) {
        return Err(ProtocolError::InvalidInput(
            "invalid WireGuard peer endpoint".to_string(),
        ));
    }
    if let Some(dns) = &config.dns_server {
        if dns.parse::<IpAddr>().is_err() {
            return Err(ProtocolError::InvalidInput(
                "invalid WireGuard DNS server".to_string(),
            ));
        }
    }
    let allowed_ips = config
        .allowed_ips
        .clone()
        .unwrap_or_else(|| "0.0.0.0/0, ::/0".to_string());
    if !validate_allowed_ips(&allowed_ips) {
        return Err(ProtocolError::InvalidInput(
            "invalid WireGuard AllowedIPs".to_string(),
        ));
    }

    // Only daemon-generated keys/fields are rendered. No hooks are accepted.
    let mut content = String::new();
    content.push_str("[Interface]\n");
    content.push_str(&format!("PrivateKey = {}\n", config.private_key));
    content.push_str(&format!("Address = {}\n", config.local_ip_address));
    if let Some(dns) = &config.dns_server {
        content.push_str(&format!("DNS = {dns}\n"));
    }
    content.push_str("\n[Peer]\n");
    content.push_str(&format!("PublicKey = {}\n", config.peer_public_key));
    content.push_str(&format!("Endpoint = {}\n", config.peer_endpoint));
    content.push_str(&format!("AllowedIPs = {allowed_ips}\n"));
    Ok(RenderedWireguard { interface, content })
}

pub fn generate_keys(ctx: &DaemonContext) -> Result<WireguardKeys, ProtocolError> {
    let wg = ctx
        .tools
        .wg
        .as_deref()
        .ok_or_else(|| ProtocolError::ToolUnavailable("wg is not installed".to_string()))?;
    let generated = ctx.runner.run(wg, &["genkey"], None)?;
    if !generated.success {
        return Err(ProtocolError::OperationFailed(format!(
            "wg genkey failed: {}",
            generated.failure_detail()
        )));
    }
    let private_key = generated.stdout.trim().to_string();
    if !validate_wg_key(&private_key) {
        return Err(ProtocolError::OperationFailed(
            "wg genkey returned an invalid key".to_string(),
        ));
    }
    let public = ctx
        .runner
        .run(wg, &["pubkey"], Some(private_key.as_bytes()))?;
    if !public.success {
        // Never include key material in the error.
        return Err(ProtocolError::OperationFailed(
            "wg pubkey failed; key was not retained".to_string(),
        ));
    }
    let public_key = public.stdout.trim().to_string();
    if !validate_wg_key(&public_key) {
        return Err(ProtocolError::OperationFailed(
            "wg pubkey returned an invalid key".to_string(),
        ));
    }
    Ok(WireguardKeys {
        private_key,
        public_key,
    })
}

fn ensure_wireguard_dir(dir: &Path) -> Result<(), ProtocolError> {
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|e| {
            ProtocolError::OperationFailed(format!("cannot create {}: {e}", dir.display()))
        })?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            ProtocolError::OperationFailed(format!("cannot restrict {}: {e}", dir.display()))
        })?;
    }
    let meta = fs::symlink_metadata(dir).map_err(|e| {
        ProtocolError::OperationFailed(format!("cannot inspect {}: {e}", dir.display()))
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(ProtocolError::OperationFailed(
            "WireGuard directory must be a real directory".to_string(),
        ));
    }
    Ok(())
}

pub fn write_config(ctx: &DaemonContext, config: &WireguardConfig) -> Result<Ack, ProtocolError> {
    let rendered = render_config(config)?;
    ensure_wireguard_dir(&ctx.wireguard_dir)?;
    let path = ctx
        .wireguard_dir
        .join(format!("{}.conf", rendered.interface));
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(ProtocolError::OperationFailed(
                "refusing to replace a non-regular WireGuard config".to_string(),
            ));
        }
    }
    let tmp = ctx.wireguard_dir.join(format!(
        ".{}.conf.tmp-{}-{}",
        rendered.interface,
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(|e| ProtocolError::OperationFailed(format!("cannot create config: {e}")))?;
    file.write_all(rendered.content.as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(&tmp);
            ProtocolError::OperationFailed(format!("cannot write config: {e}"))
        })?;
    drop(file);
    if unsafe { libc::geteuid() } == 0 {
        std::os::unix::fs::chown(&tmp, Some(0), Some(0)).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            ProtocolError::OperationFailed(format!("cannot set config owner: {e}"))
        })?;
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        ProtocolError::OperationFailed(format!("cannot restrict config: {e}"))
    })?;
    fs::rename(&tmp, &path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        ProtocolError::OperationFailed(format!("cannot install config: {e}"))
    })?;
    Ok(Ack {
        message: format!(
            "WireGuard configuration written for {} with root-only access",
            rendered.interface
        ),
    })
}

fn interface_arg(name: Option<&str>) -> Result<String, ProtocolError> {
    let name = name.unwrap_or(DEFAULT_INTERFACE).to_string();
    validate_interface_name(&name)?;
    Ok(name)
}

pub fn wireguard_up(ctx: &DaemonContext, name: Option<&str>) -> Result<Ack, ProtocolError> {
    let interface = interface_arg(name)?;
    let config = ctx.wireguard_dir.join(format!("{interface}.conf"));
    let meta = fs::symlink_metadata(&config).map_err(|_| {
        ProtocolError::InvalidInput(format!("no managed configuration for {interface}"))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(ProtocolError::OperationFailed(
            "managed WireGuard configuration is not a regular file".to_string(),
        ));
    }
    let wg_quick =
        ctx.tools.wg_quick.as_deref().ok_or_else(|| {
            ProtocolError::ToolUnavailable("wg-quick is not installed".to_string())
        })?;
    let output = ctx.runner.run(wg_quick, &["up", &interface], None)?;
    if !output.success {
        return Err(ProtocolError::OperationFailed(format!(
            "could not bring up {interface}: {}",
            output.failure_detail()
        )));
    }
    Ok(Ack {
        message: format!("WireGuard interface {interface} is up"),
    })
}

pub fn wireguard_down(ctx: &DaemonContext, name: Option<&str>) -> Result<Ack, ProtocolError> {
    let interface = interface_arg(name)?;
    let wg_quick =
        ctx.tools.wg_quick.as_deref().ok_or_else(|| {
            ProtocolError::ToolUnavailable("wg-quick is not installed".to_string())
        })?;
    let output = ctx.runner.run(wg_quick, &["down", &interface], None)?;
    if !output.success {
        return Err(ProtocolError::OperationFailed(format!(
            "could not bring down {interface}: {}",
            output.failure_detail()
        )));
    }
    Ok(Ack {
        message: format!("WireGuard interface {interface} is down"),
    })
}

pub fn parse_telemetry(line: &str) -> Option<WireguardTelemetryInfo> {
    let cols: Vec<&str> = line.split('\t').collect();
    if cols.len() < 7 {
        return None;
    }
    let endpoint_ip = match cols[2].trim() {
        "(none)" | "" => None,
        endpoint => {
            let without_port = match endpoint.rfind(':') {
                Some(pos) => &endpoint[..pos],
                None => endpoint,
            };
            let trimmed = without_port
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']');
            if trimmed.is_empty() {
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
    Some(WireguardTelemetryInfo {
        interface_name: cols[0].to_string(),
        endpoint_ip,
        latest_handshake,
        bytes_received: cols[5].parse().unwrap_or(0),
        bytes_sent: cols[6].parse().unwrap_or(0),
    })
}

pub fn telemetry(
    ctx: &DaemonContext,
    name: Option<&str>,
) -> Result<Vec<WireguardTelemetryInfo>, ProtocolError> {
    let interface = interface_arg(name)?;
    let wg = ctx
        .tools
        .wg
        .as_deref()
        .ok_or_else(|| ProtocolError::ToolUnavailable("wg is not installed".to_string()))?;
    let output = ctx.runner.run(wg, &["show", &interface, "dump"], None)?;
    if !output.success {
        // The interface may simply not exist; report an empty list rather than
        // leaking arbitrary stderr.
        return Ok(Vec::new());
    }
    Ok(output
        .stdout
        .lines()
        .filter_map(parse_telemetry)
        .take(security_hub_protocol::MAX_LIST_ITEMS)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(ch: char) -> String {
        let mut value = String::new();
        value.push_str(&ch.to_string().repeat(43));
        value.push('=');
        value
    }

    fn valid_config() -> WireguardConfig {
        WireguardConfig {
            private_key: key('A'),
            local_ip_address: "10.0.0.2/32".to_string(),
            dns_server: Some("1.1.1.1".to_string()),
            peer_public_key: key('B'),
            peer_endpoint: "vpn.example.com:51820".to_string(),
            allowed_ips: Some("0.0.0.0/0, ::/0".to_string()),
            interface_name: Some("wg0".to_string()),
        }
    }

    #[test]
    fn renders_valid_config_without_hooks() {
        let rendered = render_config(&valid_config()).unwrap();
        assert_eq!(rendered.interface, "wg0");
        assert!(rendered.content.contains("PrivateKey = AAAA"));
        assert!(rendered
            .content
            .contains("Endpoint = vpn.example.com:51820"));
        for hook in ["PreUp", "PostUp", "PreDown", "PostDown"] {
            assert!(!rendered.content.contains(hook));
        }
    }

    #[test]
    fn rejects_injection_in_every_field() {
        let mut config = valid_config();
        config.peer_endpoint = "vpn.example.com:51820\nPostUp = id".to_string();
        assert!(render_config(&config).is_err());

        let mut config = valid_config();
        config.interface_name = Some("wg0\nPostUp=id".to_string());
        assert!(render_config(&config).is_err());

        let mut config = valid_config();
        config.allowed_ips = Some("0.0.0.0/0; PostUp=id".to_string());
        assert!(render_config(&config).is_err());

        let mut config = valid_config();
        config.dns_server = Some("1.1.1.1\nPostUp=id".to_string());
        assert!(render_config(&config).is_err());
    }

    #[test]
    fn rejects_bad_keys() {
        let mut config = valid_config();
        config.private_key = "not-a-key".to_string();
        assert!(render_config(&config).is_err());
    }

    #[test]
    fn parses_nmcli_lines_and_filters_vpn_types() {
        let profile = parse_nmcli_line("work-vpn:vpn:activated:yes").unwrap();
        assert_eq!(profile.name, "work-vpn");
        assert_eq!(profile.state, "connected");
        assert!(profile.auto_connect);
        assert!(is_vpn_type("wireguard"));
        assert!(is_vpn_type("vpn"));
        assert!(!is_vpn_type("802-11-wireless"));
    }

    #[test]
    fn parses_wireguard_telemetry() {
        let line = "wg0\tabc=\t203.0.113.5:51820\t0.0.0.0/0\t1728000000\t1048576\t524288";
        let telemetry = parse_telemetry(line).unwrap();
        assert_eq!(telemetry.endpoint_ip.as_deref(), Some("203.0.113.5"));
        assert_eq!(telemetry.bytes_received, 1048576);
        assert!(telemetry.latest_handshake.is_some());
        assert!(parse_telemetry("wg0\tshort").is_none());
    }

    #[test]
    fn wireguard_not_available_is_reported_as_tool_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = super::super::hosts::test_context(dir.path());
        ctx.tools.wg = None;
        assert!(matches!(
            generate_keys(&ctx),
            Err(ProtocolError::ToolUnavailable(_))
        ));
    }
}
