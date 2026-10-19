//! Shared, versioned protocol between the unprivileged desktop application and
//! the privileged `linux-security-hubd` helper.
//!
//! The protocol intentionally exposes a small, typed set of operations. It has
//! no generic shell, executable, filesystem-path, package-install or unit-file
//! request. Frames are a 4-byte big-endian length followed by a JSON body, and
//! no frame may exceed [`MAX_FRAME_SIZE`].

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};

pub const PROTOCOL_VERSION: u16 = 1;
/// Maximum accepted or emitted frame body (excluding the 4-byte header).
pub const MAX_FRAME_SIZE: usize = 64 * 1024;
pub const FRAME_HEADER_LEN: usize = 4;
/// Maximum number of bounded list rows returned in a single response.
pub const MAX_LIST_ITEMS: usize = 500;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionMismatch {
    pub expected: u16,
    pub received: u16,
}

/// Stable error codes shared by the daemon and the desktop client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", content = "detail", rename_all = "snake_case")]
pub enum ProtocolError {
    /// The kernel-reported peer is not enrolled, or policy is missing/invalid.
    Unauthorized(String),
    /// The service/policy is not available.
    Unavailable(String),
    /// Caller and daemon do not speak the same protocol version.
    VersionMismatch(VersionMismatch),
    /// A request field failed validation.
    InvalidInput(String),
    /// A required external tool is not installed.
    ToolUnavailable(String),
    /// A command ran but the operation failed, or an invariant was violated.
    OperationFailed(String),
    /// An operation exceeded its deadline.
    Timeout(String),
}

impl ProtocolError {
    pub fn code(&self) -> &'static str {
        match self {
            ProtocolError::Unauthorized(_) => "unauthorized",
            ProtocolError::Unavailable(_) => "unavailable",
            ProtocolError::VersionMismatch(_) => "version_mismatch",
            ProtocolError::InvalidInput(_) => "invalid_input",
            ProtocolError::ToolUnavailable(_) => "tool_unavailable",
            ProtocolError::OperationFailed(_) => "operation_failed",
            ProtocolError::Timeout(_) => "timeout",
        }
    }

    pub fn message(&self) -> String {
        match self {
            ProtocolError::Unauthorized(m)
            | ProtocolError::Unavailable(m)
            | ProtocolError::InvalidInput(m)
            | ProtocolError::ToolUnavailable(m)
            | ProtocolError::OperationFailed(m)
            | ProtocolError::Timeout(m) => m.clone(),
            ProtocolError::VersionMismatch(v) => format!(
                "protocol version mismatch: expected {}, received {}",
                v.expected, v.received
            ),
        }
    }

    /// A short, stable string form suitable for surfacing to the UI, e.g.
    /// `tool_unavailable:ufw`.
    pub fn wire_code(&self) -> String {
        match self {
            ProtocolError::VersionMismatch(_) => "version_mismatch".to_string(),
            other => format!("{}:{}", other.code(), other.message()),
        }
    }
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

/// A NetworkManager connection selected by its stable identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnProfileInfo {
    pub name: String,
    #[serde(rename = "type")]
    pub vpn_type: String,
    /// `connected`, `disconnected` or `connecting`.
    pub state: String,
    pub auto_connect: bool,
    pub system_owned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub name: String,
    pub description: String,
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub enabled_at_startup: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceState {
    pub name: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub protocol: String,
    pub local_address: String,
    pub remote_address: String,
    pub state: String,
    pub process_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenPortInfo {
    pub port: u16,
    pub protocol: String,
    pub process_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshAuthFailure {
    pub ip: String,
    pub failures: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireguardKeys {
    pub private_key: String,
    pub public_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireguardConfig {
    pub private_key: String,
    pub local_ip_address: String,
    pub dns_server: Option<String>,
    pub peer_public_key: String,
    pub peer_endpoint: String,
    pub allowed_ips: Option<String>,
    pub interface_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireguardTelemetryInfo {
    pub interface_name: String,
    pub endpoint_ip: Option<String>,
    pub latest_handshake: Option<String>,
    pub bytes_received: u64,
    pub bytes_sent: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolStatus {
    pub name: String,
    pub available: bool,
    /// Fixed absolute path the daemon will execute, when available.
    pub path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub protocol_version: u16,
    pub daemon_version: String,
    pub tools: Vec<ToolStatus>,
    pub firewall: bool,
    pub dns_blocking: bool,
    pub vpn: bool,
    pub wireguard: bool,
    pub services: bool,
    pub protected_reads: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthInfo {
    pub daemon_version: String,
    pub protocol_version: u16,
    /// The daemon reports its own effective UID; callers must not send one.
    pub daemon_uid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallStatus {
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsStatus {
    pub managed_entries: u32,
    pub writable: bool,
    pub external_changes_detected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsApplied {
    pub managed_entries: u32,
    pub revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ack {
    pub message: String,
}

/// Typed operations. There is deliberately no operation that accepts a command,
/// an executable path, a destination path, package names or unit contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Operation {
    Health,
    GetCapabilities,
    GetFirewallStatus,
    SetFirewallEnabled {
        enabled: bool,
    },
    GetDnsStatus,
    /// Replace only the application-managed block in `/etc/hosts`.
    ApplyDnsBlocklist {
        domains: Vec<String>,
        revision: u64,
    },
    GetVpnProfiles,
    ConnectVpn {
        name: String,
    },
    DisconnectVpn {
        name: String,
    },
    SetKillSwitch {
        enabled: bool,
    },
    SetVpnAutoconnect {
        name: String,
        enabled: bool,
    },
    GenerateWireguardKeys,
    WriteWireguardConfig {
        config: WireguardConfig,
    },
    WireguardUp {
        name: Option<String>,
    },
    WireguardDown {
        name: Option<String>,
    },
    GetWireguardTelemetry {
        name: Option<String>,
    },
    GetServices,
    SetServiceStartup {
        name: String,
        enabled: bool,
    },
    GetActiveConnections,
    GetOpenPorts,
    GetSshAuthFailures {
        window_minutes: u32,
    },
}

impl Operation {
    /// Stable name for authorization/journal logging. Never includes payload.
    pub fn name(&self) -> &'static str {
        match self {
            Operation::Health => "health",
            Operation::GetCapabilities => "get_capabilities",
            Operation::GetFirewallStatus => "get_firewall_status",
            Operation::SetFirewallEnabled { .. } => "set_firewall_enabled",
            Operation::GetDnsStatus => "get_dns_status",
            Operation::ApplyDnsBlocklist { .. } => "apply_dns_blocklist",
            Operation::GetVpnProfiles => "get_vpn_profiles",
            Operation::ConnectVpn { .. } => "connect_vpn",
            Operation::DisconnectVpn { .. } => "disconnect_vpn",
            Operation::SetKillSwitch { .. } => "set_kill_switch",
            Operation::SetVpnAutoconnect { .. } => "set_vpn_autoconnect",
            Operation::GenerateWireguardKeys => "generate_wireguard_keys",
            Operation::WriteWireguardConfig { .. } => "write_wireguard_config",
            Operation::WireguardUp { .. } => "wireguard_up",
            Operation::WireguardDown { .. } => "wireguard_down",
            Operation::GetWireguardTelemetry { .. } => "get_wireguard_telemetry",
            Operation::GetServices => "get_services",
            Operation::SetServiceStartup { .. } => "set_service_startup",
            Operation::GetActiveConnections => "get_active_connections",
            Operation::GetOpenPorts => "get_open_ports",
            Operation::GetSshAuthFailures { .. } => "get_ssh_auth_failures",
        }
    }

    /// Whether this operation changes system state.
    pub fn is_mutation(&self) -> bool {
        matches!(
            self,
            Operation::SetFirewallEnabled { .. }
                | Operation::ApplyDnsBlocklist { .. }
                | Operation::ConnectVpn { .. }
                | Operation::DisconnectVpn { .. }
                | Operation::SetKillSwitch { .. }
                | Operation::SetVpnAutoconnect { .. }
                | Operation::WriteWireguardConfig { .. }
                | Operation::WireguardUp { .. }
                | Operation::WireguardDown { .. }
                | Operation::SetServiceStartup { .. }
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum OperationResult {
    Health(HealthInfo),
    Capabilities(Capabilities),
    FirewallStatus(FirewallStatus),
    DnsStatus(DnsStatus),
    DnsApplied(DnsApplied),
    VpnProfiles(Vec<VpnProfileInfo>),
    VpnProfile(VpnProfileInfo),
    ServiceList(Vec<ServiceInfo>),
    ServiceState(ServiceState),
    ActiveConnections(Vec<ConnectionInfo>),
    OpenPorts(Vec<OpenPortInfo>),
    SshAuthFailures(Vec<SshAuthFailure>),
    WireguardKeys(WireguardKeys),
    WireguardTelemetry(Vec<WireguardTelemetryInfo>),
    Ack(Ack),
}

// ---------------------------------------------------------------------------
// Frames
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub version: u16,
    pub request_id: u64,
    pub operation: Operation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub version: u16,
    pub request_id: u64,
    /// Exactly one of `result` and `error` is set.
    pub result: Option<OperationResult>,
    pub error: Option<ProtocolError>,
}

impl Response {
    pub fn ok(request_id: u64, result: OperationResult) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            request_id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(request_id: u64, error: ProtocolError) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            request_id,
            result: None,
            error: Some(error),
        }
    }
}

/// Parse the 4-byte big-endian frame header. Rejects zero-length and oversized
/// frames before allocating a body buffer.
pub fn frame_len(header: [u8; FRAME_HEADER_LEN]) -> Result<usize, ProtocolError> {
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 {
        return Err(ProtocolError::InvalidInput(
            "empty frame is not allowed".to_string(),
        ));
    }
    if len > MAX_FRAME_SIZE {
        return Err(ProtocolError::InvalidInput(format!(
            "frame of {len} bytes exceeds the {MAX_FRAME_SIZE}-byte limit"
        )));
    }
    Ok(len)
}

/// Serialize a value into a complete length-prefixed frame.
pub fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, ProtocolError> {
    let body = serde_json::to_vec(value)
        .map_err(|e| ProtocolError::InvalidInput(format!("could not encode frame: {e}")))?;
    if body.len() > MAX_FRAME_SIZE {
        return Err(ProtocolError::OperationFailed(format!(
            "response of {} bytes exceeds the {MAX_FRAME_SIZE}-byte limit",
            body.len()
        )));
    }
    let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Deserialize a frame body.
pub fn decode_frame<T: DeserializeOwned>(body: &[u8]) -> Result<T, ProtocolError> {
    if body.len() > MAX_FRAME_SIZE {
        return Err(ProtocolError::InvalidInput(format!(
            "frame of {} bytes exceeds the {MAX_FRAME_SIZE}-byte limit",
            body.len()
        )));
    }
    serde_json::from_slice(body)
        .map_err(|e| ProtocolError::InvalidInput(format!("malformed frame: {e}")))
}

/// Blocking frame reader. Returns `Ok(None)` on a clean EOF before any byte of
/// a new header was read. A partial header is an error.
pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    let mut read = 0usize;
    while read < FRAME_HEADER_LEN {
        match reader.read(&mut header[read..]) {
            Ok(0) if read == 0 => return Ok(None),
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated frame header",
                ))
            }
            Ok(n) => read += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let len =
        frame_len(header).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.message()))?;
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    Ok(Some(body))
}

/// Blocking frame writer.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> io::Result<()> {
    let frame =
        encode_frame(value).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.message()))?;
    writer.write_all(&frame)?;
    writer.flush()
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

/// Validate a DNS name that will be placed in a managed `/etc/hosts` block.
/// Rejects whitespace, control characters, comment/line injection, leading or
/// trailing dots, empty labels, non-ASCII input and over-long names.
pub fn validate_domain(domain: &str) -> Result<(), ProtocolError> {
    if domain.is_empty() || domain.len() > 253 {
        return Err(ProtocolError::InvalidInput(
            "domain must be 1-253 bytes".to_string(),
        ));
    }
    if !domain.is_ascii() {
        return Err(ProtocolError::InvalidInput(
            "domain must be ASCII (use punycode for international names)".to_string(),
        ));
    }
    if domain.starts_with('.') || domain.ends_with('.') {
        return Err(ProtocolError::InvalidInput(
            "domain must not start or end with a dot".to_string(),
        ));
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(ProtocolError::InvalidInput(
                "domain labels must be 1-63 bytes".to_string(),
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(ProtocolError::InvalidInput(
                "domain labels must not start or end with a hyphen".to_string(),
            ));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(ProtocolError::InvalidInput(format!(
                "domain contains an invalid character: {label:?}"
            )));
        }
    }
    Ok(())
}

/// WireGuard interface names are limited to 15 characters by the kernel.
pub fn validate_interface_name(name: &str) -> Result<(), ProtocolError> {
    if name.is_empty() || name.len() > 15 {
        return Err(ProtocolError::InvalidInput(
            "interface name must be 1-15 characters".to_string(),
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'=' | b'+' | b'.' | b'-'))
    {
        return Err(ProtocolError::InvalidInput(
            "interface name contains an invalid character".to_string(),
        ));
    }
    Ok(())
}

/// NetworkManager connection identifiers are passed as a discrete argument.
/// Reject anything that could be interpreted as an option or contain control
/// characters/newlines.
pub fn validate_connection_name(name: &str) -> Result<(), ProtocolError> {
    if name.trim().is_empty() || name.len() > 128 {
        return Err(ProtocolError::InvalidInput(
            "connection name must be 1-128 characters".to_string(),
        ));
    }
    if name.starts_with('-') {
        return Err(ProtocolError::InvalidInput(
            "connection name must not start with '-'".to_string(),
        ));
    }
    if name
        .chars()
        .any(|c| c.is_control() || c == '\n' || c == '\r')
    {
        return Err(ProtocolError::InvalidInput(
            "connection name must not contain control characters".to_string(),
        ));
    }
    Ok(())
}

/// Service names come from a root-owned allowlist, but validate the shape again
/// defence-in-depth before passing them to systemctl.
pub fn validate_service_name(name: &str) -> Result<(), ProtocolError> {
    if name.is_empty() || name.len() > 256 {
        return Err(ProtocolError::InvalidInput(
            "service name must be 1-256 characters".to_string(),
        ));
    }
    if name.starts_with('-') || name.starts_with('/') {
        return Err(ProtocolError::InvalidInput(
            "service name must not be an option or path".to_string(),
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'@' | b':' | b'-'))
    {
        return Err(ProtocolError::InvalidInput(
            "service name contains an invalid character".to_string(),
        ));
    }
    Ok(())
}

pub fn validate_wg_key(key: &str) -> bool {
    key.len() == 44
        && key.ends_with('=')
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
}

pub fn validate_ip_cidr(value: &str) -> bool {
    let (addr, prefix) = match value.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (value, None),
    };
    if let Some(prefix) = prefix {
        if prefix.is_empty() || prefix.len() > 3 || !prefix.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let max = if addr.contains(':') { 128 } else { 32 };
        match prefix.parse::<u32>() {
            Ok(p) if p <= max => {}
            _ => return false,
        }
    }
    addr.parse::<std::net::IpAddr>().is_ok()
}

pub fn validate_endpoint(value: &str) -> bool {
    let (host, port) = match value.rsplit_once(':') {
        Some(parts) => parts,
        None => return false,
    };
    if host.is_empty() || host.len() > 255 {
        return false;
    }
    match port.parse::<u16>() {
        Ok(p) if p > 0 => {}
        _ => return false,
    }
    if host.starts_with('[') && host.ends_with(']') {
        return host[1..host.len() - 1]
            .parse::<std::net::Ipv6Addr>()
            .is_ok();
    }
    host.parse::<std::net::IpAddr>().is_ok() || validate_domain(host).is_ok()
}

pub fn validate_allowed_ips(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && value
            .split(',')
            .map(str::trim)
            .all(|entry| !entry.is_empty() && validate_ip_cidr(entry))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request() -> Request {
        Request {
            version: PROTOCOL_VERSION,
            request_id: 42,
            operation: Operation::SetFirewallEnabled { enabled: true },
        }
    }

    #[test]
    fn request_round_trip() {
        let request = sample_request();
        let frame = encode_frame(&request).unwrap();
        assert_eq!(
            frame_len(frame[..4].try_into().unwrap()).unwrap(),
            frame.len() - 4
        );
        let mut cursor = std::io::Cursor::new(frame);
        let body = read_frame(&mut cursor).unwrap().unwrap();
        assert_eq!(decode_frame::<Request>(&body).unwrap(), request);
    }

    #[test]
    fn response_round_trip() {
        let response = Response::ok(
            7,
            OperationResult::FirewallStatus(FirewallStatus { enabled: false }),
        );
        let mut buf = Vec::new();
        write_frame(&mut buf, &response).unwrap();
        let mut cursor = std::io::Cursor::new(buf);
        let body = read_frame(&mut cursor).unwrap().unwrap();
        assert_eq!(decode_frame::<Response>(&body).unwrap(), response);
    }

    #[test]
    fn unknown_operation_is_rejected() {
        let body = br#"{"version":1,"request_id":1,"operation":{"op":"run_shell","cmd":"id"}}"#;
        assert!(decode_frame::<Request>(body).is_err());
    }

    #[test]
    fn unsupported_version_is_detected_by_server_contract() {
        let request: Request =
            decode_frame(br#"{"version":999,"request_id":1,"operation":{"op":"health"}}"#).unwrap();
        assert_ne!(request.version, PROTOCOL_VERSION);
    }

    #[test]
    fn truncated_json_is_rejected() {
        assert!(decode_frame::<Request>(br#"{"version":1,"request_id":"#).is_err());
    }

    #[test]
    fn oversized_frame_is_rejected_before_allocation() {
        let header = ((MAX_FRAME_SIZE + 1) as u32).to_be_bytes();
        assert!(matches!(
            frame_len(header),
            Err(ProtocolError::InvalidInput(_))
        ));
    }

    #[test]
    fn zero_length_frame_is_rejected() {
        assert!(frame_len([0, 0, 0, 0]).is_err());
    }

    #[test]
    fn truncated_frame_body_is_an_io_error() {
        let mut cursor = std::io::Cursor::new(vec![0, 0, 0, 10, b'{']);
        assert!(read_frame(&mut cursor).is_err());
    }

    #[test]
    fn oversized_response_cannot_be_encoded() {
        let response = Response::ok(
            1,
            OperationResult::Ack(Ack {
                message: "x".repeat(MAX_FRAME_SIZE + 10),
            }),
        );
        assert!(encode_frame(&response).is_err());
    }

    #[test]
    fn error_codes_are_stable() {
        assert_eq!(
            ProtocolError::Unauthorized("no".into()).wire_code(),
            "unauthorized:no"
        );
        assert_eq!(
            ProtocolError::ToolUnavailable("ufw".into()).wire_code(),
            "tool_unavailable:ufw"
        );
        assert_eq!(
            ProtocolError::VersionMismatch(VersionMismatch {
                expected: 1,
                received: 2
            })
            .wire_code(),
            "version_mismatch"
        );
    }

    #[test]
    fn domain_validation_rejects_injection() {
        for bad in [
            "",
            "evil.com\n0.0.0.0 x",
            "evil.com # comment",
            "evil.com\r\n",
            "-evil.com",
            "evil..com",
            ".evil.com",
            "evil.com.",
            "evil .com",
            "evil.com\tother",
            "héllo.com",
            &"a".repeat(254),
        ] {
            assert!(
                validate_domain(bad).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
        for good in [
            "example.com",
            "ads.example.co.uk",
            "xn--bcher-kva.example",
            "_dmarc.example.com",
        ] {
            assert!(validate_domain(good).is_ok(), "expected {good:?} to pass");
        }
    }

    #[test]
    fn connection_name_rejects_options_and_newlines() {
        assert!(validate_connection_name("--help").is_err());
        assert!(validate_connection_name("vpn\nkill").is_err());
        assert!(validate_connection_name("Work VPN").is_ok());
    }

    #[test]
    fn service_name_rejects_paths_and_options() {
        for bad in [
            "/etc/systemd/system/x.service",
            "--now",
            "foo bar",
            "foo;id",
        ] {
            assert!(validate_service_name(bad).is_err(), "{bad:?}");
        }
        assert!(validate_service_name("sshd.service").is_ok());
        assert!(validate_service_name("user@1000.service").is_ok());
    }

    #[test]
    fn wireguard_input_validation() {
        assert!(validate_interface_name("wg0").is_ok());
        assert!(validate_interface_name("wg0\nPostUp=id").is_err());
        assert!(validate_interface_name("this-name-is-too-long").is_err());
        assert!(validate_wg_key(&format!("{}=", "A".repeat(43))));
        assert!(!validate_wg_key("short"));
        assert!(validate_ip_cidr("10.0.0.2/32"));
        assert!(validate_ip_cidr("::/0"));
        assert!(!validate_ip_cidr("10.0.0.2/99"));
        assert!(validate_endpoint("vpn.example.com:51820"));
        assert!(validate_endpoint("1.2.3.4:51820"));
        assert!(!validate_endpoint("vpn.example.com"));
        assert!(!validate_endpoint("--help:1"));
        assert!(validate_allowed_ips("0.0.0.0/0, ::/0"));
        assert!(!validate_allowed_ips("0.0.0.0/0; PostUp=id"));
    }
}
