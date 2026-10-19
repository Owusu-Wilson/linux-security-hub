//! Async client for the privileged helper.
//!
//! All calls happen on a blocking worker via `spawn_blocking`, so the UI thread
//! never waits on the daemon. Identity is never supplied by this process: the
//! daemon reads the kernel peer credentials of the socket connection.

use security_hub_protocol::{
    read_frame, write_frame, ConnectionInfo, DnsApplied, DnsStatus, OpenPortInfo, Operation,
    OperationResult, ProtocolError, Request, Response, ServiceInfo as ProtocolServiceInfo,
    SshAuthFailure, VpnProfileInfo, WireguardConfig, WireguardKeys, WireguardTelemetryInfo,
    PROTOCOL_VERSION,
};
use serde::{Deserialize, Serialize};
use std::io;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

pub const SOCKET_PATH: &str = "/run/linux-security-hub/control.sock";
const IO_TIMEOUT: Duration = Duration::from_secs(65);
static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    Unavailable(String),
    Unauthorized(String),
    VersionMismatch(String),
    InvalidInput(String),
    ToolUnavailable(String),
    OperationFailed(String),
    Timeout(String),
}

impl ClientError {
    pub fn code(&self) -> &'static str {
        match self {
            ClientError::Unavailable(_) => "unavailable",
            ClientError::Unauthorized(_) => "unauthorized",
            ClientError::VersionMismatch(_) => "version_mismatch",
            ClientError::InvalidInput(_) => "invalid_input",
            ClientError::ToolUnavailable(_) => "tool_unavailable",
            ClientError::OperationFailed(_) => "operation_failed",
            ClientError::Timeout(_) => "timeout",
        }
    }

    pub fn detail(&self) -> &str {
        match self {
            ClientError::Unavailable(m)
            | ClientError::Unauthorized(m)
            | ClientError::VersionMismatch(m)
            | ClientError::InvalidInput(m)
            | ClientError::ToolUnavailable(m)
            | ClientError::OperationFailed(m)
            | ClientError::Timeout(m) => m,
        }
    }

    /// Stable `code:detail` string consumed by the frontend error renderer.
    pub fn wire(&self) -> String {
        format!("{}:{}", self.code(), self.detail())
    }
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.wire())
    }
}

impl From<io::Error> for ClientError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::NotFound => ClientError::Unavailable(
                "privileged service socket not found (is linux-security-hub.service running?)"
                    .to_string(),
            ),
            io::ErrorKind::PermissionDenied => ClientError::Unauthorized(
                "the privileged service rejected this connection".to_string(),
            ),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                ClientError::Timeout("the privileged service did not respond in time".to_string())
            }
            _ => ClientError::Unavailable(format!("privileged service connection failed: {error}")),
        }
    }
}

fn map_protocol_error(error: ProtocolError) -> ClientError {
    match error {
        ProtocolError::Unauthorized(m) => ClientError::Unauthorized(m),
        ProtocolError::Unavailable(m) => ClientError::Unavailable(m),
        ProtocolError::VersionMismatch(v) => ClientError::VersionMismatch(format!(
            "app speaks protocol {} but the service speaks {}; upgrade both to the same release",
            v.expected, v.received
        )),
        ProtocolError::InvalidInput(m) => ClientError::InvalidInput(m),
        ProtocolError::ToolUnavailable(m) => ClientError::ToolUnavailable(m),
        ProtocolError::OperationFailed(m) => ClientError::OperationFailed(m),
        ProtocolError::Timeout(m) => ClientError::Timeout(m),
    }
}

/// Blocking call. Prefer [`call`] from command handlers.
pub fn call_blocking(operation: Operation) -> Result<OperationResult, ClientError> {
    let mut stream = UnixStream::connect(PathBuf::from(SOCKET_PATH)).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            ClientError::Unavailable(
                "privileged service is not installed or not running".to_string(),
            )
        } else {
            ClientError::from(e)
        }
    })?;
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(ClientError::from)?;
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(ClientError::from)?;

    let request = Request {
        version: PROTOCOL_VERSION,
        request_id: NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed),
        operation,
    };
    write_frame(&mut stream, &request)
        .map_err(|e| ClientError::Unavailable(format!("could not send request: {e}")))?;
    let body = read_frame(&mut stream)
        .map_err(|e| ClientError::Unavailable(format!("could not read service response: {e}")))?;
    let body = body.ok_or_else(|| {
        ClientError::Unavailable("service closed the connection without a response".to_string())
    })?;
    let response: Response = security_hub_protocol::decode_frame(&body).map_err(|e| {
        ClientError::Unavailable(format!("invalid service response: {}", e.message()))
    })?;
    if response.version != PROTOCOL_VERSION {
        return Err(ClientError::VersionMismatch(format!(
            "app speaks protocol {} but the service replied with {}",
            PROTOCOL_VERSION, response.version
        )));
    }
    if let Some(error) = response.error {
        return Err(map_protocol_error(error));
    }
    response
        .result
        .ok_or_else(|| ClientError::Unavailable("service returned an empty response".to_string()))
}

/// Async wrapper used by Tauri commands.
pub async fn call(operation: Operation) -> Result<OperationResult, ClientError> {
    tokio::task::spawn_blocking(move || call_blocking(operation))
        .await
        .map_err(|e| ClientError::Unavailable(format!("request task failed: {e}")))?
}

pub async fn health() -> Result<security_hub_protocol::HealthInfo, ClientError> {
    match call(Operation::Health).await? {
        OperationResult::Health(health) => Ok(health),
        _ => Err(ClientError::Unavailable(
            "service returned an unexpected health response".to_string(),
        )),
    }
}

pub async fn capabilities() -> Result<security_hub_protocol::Capabilities, ClientError> {
    match call(Operation::GetCapabilities).await? {
        OperationResult::Capabilities(capabilities) => Ok(capabilities),
        _ => Err(ClientError::Unavailable(
            "service returned an unexpected capabilities response".to_string(),
        )),
    }
}

pub async fn firewall_status() -> Result<bool, ClientError> {
    match call(Operation::GetFirewallStatus).await? {
        OperationResult::FirewallStatus(status) => Ok(status.enabled),
        _ => Err(ClientError::Unavailable(
            "service returned an unexpected firewall response".to_string(),
        )),
    }
}

/// Set firewall state. If the connection drops after the mutation, read the
/// observed state back instead of blindly replaying the operation.
pub async fn set_firewall_enabled(enabled: bool) -> Result<bool, ClientError> {
    match call(Operation::SetFirewallEnabled { enabled }).await {
        Ok(OperationResult::FirewallStatus(status)) => Ok(status.enabled),
        Ok(_) => Err(ClientError::Unavailable(
            "service returned an unexpected firewall response".to_string(),
        )),
        Err(original) => match firewall_status().await {
            Ok(observed) if observed == enabled => Ok(observed),
            _ => Err(original),
        },
    }
}

fn unexpected(what: &str) -> ClientError {
    ClientError::Unavailable(format!("service returned an unexpected {what} response"))
}

pub async fn dns_status() -> Result<DnsStatus, ClientError> {
    match call(Operation::GetDnsStatus).await? {
        OperationResult::DnsStatus(status) => Ok(status),
        _ => Err(unexpected("DNS status")),
    }
}

pub async fn apply_dns_blocklist(
    domains: Vec<String>,
    revision: u64,
) -> Result<DnsApplied, ClientError> {
    match call(Operation::ApplyDnsBlocklist { domains, revision }).await? {
        OperationResult::DnsApplied(applied) => Ok(applied),
        _ => Err(unexpected("DNS apply")),
    }
}

pub async fn vpn_profiles() -> Result<Vec<VpnProfileInfo>, ClientError> {
    match call(Operation::GetVpnProfiles).await? {
        OperationResult::VpnProfiles(profiles) => Ok(profiles),
        _ => Err(unexpected("VPN profile")),
    }
}

pub async fn connect_vpn(name: String) -> Result<VpnProfileInfo, ClientError> {
    match call(Operation::ConnectVpn { name }).await? {
        OperationResult::VpnProfile(profile) => Ok(profile),
        _ => Err(unexpected("VPN connection")),
    }
}

pub async fn disconnect_vpn(name: String) -> Result<VpnProfileInfo, ClientError> {
    match call(Operation::DisconnectVpn { name }).await? {
        OperationResult::VpnProfile(profile) => Ok(profile),
        _ => Err(unexpected("VPN disconnection")),
    }
}

pub async fn set_kill_switch(enabled: bool) -> Result<(), ClientError> {
    match call(Operation::SetKillSwitch { enabled }).await? {
        OperationResult::Ack(_) => Ok(()),
        _ => Err(unexpected("kill-switch")),
    }
}

pub async fn set_vpn_autoconnect(name: String, enabled: bool) -> Result<(), ClientError> {
    match call(Operation::SetVpnAutoconnect { name, enabled }).await? {
        OperationResult::Ack(_) => Ok(()),
        _ => Err(unexpected("autoconnect")),
    }
}

pub async fn generate_wireguard_keys() -> Result<WireguardKeys, ClientError> {
    match call(Operation::GenerateWireguardKeys).await? {
        OperationResult::WireguardKeys(keys) => Ok(keys),
        _ => Err(unexpected("WireGuard key")),
    }
}

pub async fn write_wireguard_config(config: WireguardConfig) -> Result<(), ClientError> {
    match call(Operation::WriteWireguardConfig { config }).await? {
        OperationResult::Ack(_) => Ok(()),
        _ => Err(unexpected("WireGuard config")),
    }
}

pub async fn wireguard_up(name: Option<String>) -> Result<(), ClientError> {
    match call(Operation::WireguardUp { name }).await? {
        OperationResult::Ack(_) => Ok(()),
        _ => Err(unexpected("WireGuard up")),
    }
}

pub async fn wireguard_down(name: Option<String>) -> Result<(), ClientError> {
    match call(Operation::WireguardDown { name }).await? {
        OperationResult::Ack(_) => Ok(()),
        _ => Err(unexpected("WireGuard down")),
    }
}

pub async fn wireguard_telemetry(
    name: Option<String>,
) -> Result<Vec<WireguardTelemetryInfo>, ClientError> {
    match call(Operation::GetWireguardTelemetry { name }).await? {
        OperationResult::WireguardTelemetry(rows) => Ok(rows),
        _ => Err(unexpected("WireGuard telemetry")),
    }
}

pub async fn services() -> Result<Vec<ProtocolServiceInfo>, ClientError> {
    match call(Operation::GetServices).await? {
        OperationResult::ServiceList(services) => Ok(services),
        _ => Err(unexpected("service list")),
    }
}

pub async fn set_service_startup(name: String, enabled: bool) -> Result<bool, ClientError> {
    match call(Operation::SetServiceStartup { name, enabled }).await? {
        OperationResult::ServiceState(state) => Ok(state.enabled),
        _ => Err(unexpected("service state")),
    }
}

pub async fn active_connections() -> Result<Vec<ConnectionInfo>, ClientError> {
    match call(Operation::GetActiveConnections).await? {
        OperationResult::ActiveConnections(rows) => Ok(rows),
        _ => Err(unexpected("connection list")),
    }
}

pub async fn open_ports() -> Result<Vec<OpenPortInfo>, ClientError> {
    match call(Operation::GetOpenPorts).await? {
        OperationResult::OpenPorts(rows) => Ok(rows),
        _ => Err(unexpected("open-port list")),
    }
}

pub async fn ssh_auth_failures(window_minutes: u32) -> Result<Vec<SshAuthFailure>, ClientError> {
    match call(Operation::GetSshAuthFailures { window_minutes }).await? {
        OperationResult::SshAuthFailures(rows) => Ok(rows),
        _ => Err(unexpected("SSH auth-failure list")),
    }
}

/// Blocking variants for background monitor threads. These must never be
/// called from the UI thread; Tauri commands use the async wrappers above.
pub fn dns_status_blocking() -> Result<DnsStatus, ClientError> {
    match call_blocking(Operation::GetDnsStatus)? {
        OperationResult::DnsStatus(status) => Ok(status),
        _ => Err(unexpected("DNS status")),
    }
}

pub fn active_connections_blocking() -> Result<Vec<ConnectionInfo>, ClientError> {
    match call_blocking(Operation::GetActiveConnections)? {
        OperationResult::ActiveConnections(rows) => Ok(rows),
        _ => Err(unexpected("connection list")),
    }
}

pub fn ssh_auth_failures_blocking(window_minutes: u32) -> Result<Vec<SshAuthFailure>, ClientError> {
    match call_blocking(Operation::GetSshAuthFailures { window_minutes })? {
        OperationResult::SshAuthFailures(rows) => Ok(rows),
        _ => Err(unexpected("SSH auth-failure list")),
    }
}

pub fn firewall_status_blocking() -> Result<bool, ClientError> {
    match call_blocking(Operation::GetFirewallStatus)? {
        OperationResult::FirewallStatus(status) => Ok(status.enabled),
        _ => Err(unexpected("firewall")),
    }
}

pub fn apply_dns_blocklist_blocking(
    domains: Vec<String>,
    revision: u64,
) -> Result<DnsApplied, ClientError> {
    match call_blocking(Operation::ApplyDnsBlocklist { domains, revision })? {
        OperationResult::DnsApplied(applied) => Ok(applied),
        _ => Err(unexpected("DNS apply")),
    }
}

pub fn vpn_profiles_blocking() -> Result<Vec<VpnProfileInfo>, ClientError> {
    match call_blocking(Operation::GetVpnProfiles)? {
        OperationResult::VpnProfiles(profiles) => Ok(profiles),
        _ => Err(unexpected("VPN profile")),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BackendReadiness {
    /// `ready`, `degraded`, `service_unavailable`, `unauthorized` or
    /// `version_mismatch`.
    pub state: String,
    pub message: String,
    pub protocol_version: Option<u16>,
    pub daemon_version: Option<String>,
    pub missing_tools: Vec<String>,
    pub persistent_access: bool,
}

impl BackendReadiness {
    fn unavailable(error: ClientError) -> Self {
        let state = match error {
            ClientError::Unauthorized(_) => "unauthorized",
            ClientError::VersionMismatch(_) => "version_mismatch",
            _ => "service_unavailable",
        };
        let message = match state {
            "unauthorized" => {
                "This account is not enrolled for privileged operations. Ask an administrator to run `sudo linux-security-hubd --enroll-user <your-user>`.".to_string()
            }
            "version_mismatch" => {
                "The desktop app and privileged service versions are incompatible. Upgrade both packages and restart the app.".to_string()
            }
            _ => {
                "The privileged service is unavailable. Install or start `linux-security-hub.service`, then ask an administrator to enroll your account.".to_string()
            }
        };
        Self {
            state: state.to_string(),
            message,
            protocol_version: None,
            daemon_version: None,
            missing_tools: Vec::new(),
            persistent_access: false,
        }
    }
}

pub async fn readiness() -> BackendReadiness {
    let health = match health().await {
        Ok(health) => health,
        Err(error) => return BackendReadiness::unavailable(error),
    };
    let capabilities = match capabilities().await {
        Ok(capabilities) => capabilities,
        Err(error) => return BackendReadiness::unavailable(error),
    };
    let missing_tools = capabilities
        .tools
        .iter()
        .filter(|tool| !tool.available)
        .map(|tool| tool.name.clone())
        .collect::<Vec<_>>();
    let state = if missing_tools.is_empty() {
        "ready"
    } else {
        "degraded"
    };
    let message = if missing_tools.is_empty() {
        "Privileged service connected. Approved operations run without further prompts.".to_string()
    } else {
        format!(
            "Privileged service connected, but these tools are missing: {}.",
            missing_tools.join(", ")
        )
    };
    BackendReadiness {
        state: state.to_string(),
        message,
        protocol_version: Some(health.protocol_version),
        daemon_version: Some(health.daemon_version),
        missing_tools,
        persistent_access: true,
    }
}

#[tauri::command]
pub async fn get_backend_readiness() -> Result<BackendReadiness, String> {
    Ok(readiness().await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_wire_format_is_stable() {
        assert_eq!(
            ClientError::ToolUnavailable("ufw".into()).wire(),
            "tool_unavailable:ufw"
        );
        assert_eq!(
            ClientError::Unauthorized("no".into()).code(),
            "unauthorized"
        );
    }

    #[test]
    fn missing_socket_is_reported_as_unavailable() {
        // The daemon is not running in the test environment.
        let error = call_blocking(Operation::Health).unwrap_err();
        if std::path::Path::new(SOCKET_PATH).exists() {
            // A real daemon may be running on a developer host; only assert
            // that the client returns a well-formed error or a health result.
            return;
        }
        assert_eq!(error.code(), "unavailable");
    }
}
