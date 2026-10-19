//! Privileged operations. Every operation is typed and fixed-purpose.

pub mod firewall;
pub mod hosts;
pub mod monitoring;
pub mod services;
pub mod vpn;

use crate::auth::PolicyStore;
use crate::runner::{resolve_tool, CommandRunner};
use security_hub_protocol::{
    Capabilities, HealthInfo, Operation, OperationResult, ProtocolError, ToolStatus,
    PROTOCOL_VERSION,
};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const DAEMON_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SYSTEM_HOSTS_PATH: &str = "/etc/hosts";
pub const SYSTEM_STATE_DIR: &str = "/var/lib/linux-security-hub";
pub const SYSTEM_WIREGUARD_DIR: &str = "/etc/wireguard";
pub const SYSTEM_SERVICE_ALLOWLIST: &str = "/etc/linux-security-hub/services.allow";

/// Absolute tool paths detected at startup. Missing tools disable only the
/// features that need them.
#[derive(Debug, Clone, Default)]
pub struct Tools {
    pub ufw: Option<PathBuf>,
    pub nmcli: Option<PathBuf>,
    pub systemctl: Option<PathBuf>,
    pub ss: Option<PathBuf>,
    pub wg: Option<PathBuf>,
    pub wg_quick: Option<PathBuf>,
    pub iptables: Option<PathBuf>,
    pub journalctl: Option<PathBuf>,
}

impl Tools {
    pub fn detect() -> Self {
        Self {
            ufw: resolve_tool("ufw"),
            nmcli: resolve_tool("nmcli"),
            systemctl: resolve_tool("systemctl"),
            ss: resolve_tool("ss"),
            wg: resolve_tool("wg"),
            wg_quick: resolve_tool("wg-quick"),
            iptables: resolve_tool("iptables"),
            journalctl: resolve_tool("journalctl"),
        }
    }

    pub fn statuses(&self) -> Vec<ToolStatus> {
        [
            ("ufw", &self.ufw),
            ("nmcli", &self.nmcli),
            ("systemctl", &self.systemctl),
            ("ss", &self.ss),
            ("wg", &self.wg),
            ("wg-quick", &self.wg_quick),
            ("iptables", &self.iptables),
            ("journalctl", &self.journalctl),
        ]
        .into_iter()
        .map(|(name, path)| ToolStatus {
            name: name.to_string(),
            available: path.is_some(),
            path: path.as_ref().map(|p| p.to_string_lossy().into_owned()),
        })
        .collect()
    }
}

/// Paths and shared state for the daemon. Production values are fixed; tests
/// construct this with temporary paths.
pub struct DaemonContext {
    pub runner: CommandRunner,
    pub tools: Tools,
    pub policy: PolicyStore,
    pub hosts_path: PathBuf,
    pub hosts_backup_path: PathBuf,
    pub hosts_state_path: PathBuf,
    pub hosts_state: Mutex<hosts::HostsState>,
    pub service_allowlist: PathBuf,
    pub state_dir: PathBuf,
    pub wireguard_dir: PathBuf,
    /// Serializes mutations that touch shared system state.
    pub mutation_lock: Mutex<()>,
}

impl DaemonContext {
    pub fn system() -> Self {
        let state_dir = PathBuf::from(SYSTEM_STATE_DIR);
        Self {
            runner: CommandRunner::default(),
            tools: Tools::detect(),
            policy: PolicyStore::system(),
            hosts_path: PathBuf::from(SYSTEM_HOSTS_PATH),
            hosts_backup_path: state_dir.join("hosts.backup"),
            hosts_state_path: state_dir.join("hosts-state.json"),
            hosts_state: Mutex::new(hosts::HostsState::default()),
            service_allowlist: PathBuf::from(SYSTEM_SERVICE_ALLOWLIST),
            state_dir,
            wireguard_dir: PathBuf::from(SYSTEM_WIREGUARD_DIR),
            mutation_lock: Mutex::new(()),
        }
    }

    pub fn ufw(&self) -> Result<&Path, ProtocolError> {
        self.tools
            .ufw
            .as_deref()
            .ok_or_else(|| ProtocolError::ToolUnavailable("ufw is not installed".to_string()))
    }

    pub fn systemctl(&self) -> Result<&Path, ProtocolError> {
        self.tools
            .systemctl
            .as_deref()
            .ok_or_else(|| ProtocolError::ToolUnavailable("systemctl is not installed".to_string()))
    }

    pub fn nmcli(&self) -> Result<&Path, ProtocolError> {
        self.tools.nmcli.as_deref().ok_or_else(|| {
            ProtocolError::ToolUnavailable("nmcli (NetworkManager) is not installed".to_string())
        })
    }

    pub fn ss(&self) -> Result<&Path, ProtocolError> {
        self.tools.ss.as_deref().ok_or_else(|| {
            ProtocolError::ToolUnavailable("ss (iproute2) is not installed".to_string())
        })
    }

    pub fn journalctl(&self) -> Result<&Path, ProtocolError> {
        self.tools.journalctl.as_deref().ok_or_else(|| {
            ProtocolError::ToolUnavailable("journalctl is not installed".to_string())
        })
    }

    pub fn capabilities(&self) -> Capabilities {
        Capabilities {
            protocol_version: PROTOCOL_VERSION,
            daemon_version: DAEMON_VERSION.to_string(),
            tools: self.tools.statuses(),
            firewall: self.tools.ufw.is_some(),
            dns_blocking: true,
            vpn: self.tools.nmcli.is_some(),
            wireguard: self.tools.wg.is_some() && self.tools.wg_quick.is_some(),
            services: self.tools.systemctl.is_some(),
            protected_reads: self.tools.ss.is_some(),
        }
    }
}

pub fn dispatch(
    ctx: &DaemonContext,
    operation: &Operation,
) -> Result<OperationResult, ProtocolError> {
    match operation {
        Operation::Health => Ok(OperationResult::Health(HealthInfo {
            daemon_version: DAEMON_VERSION.to_string(),
            protocol_version: PROTOCOL_VERSION,
            // SAFETY: geteuid has no preconditions.
            daemon_uid: unsafe { libc::geteuid() },
        })),
        Operation::GetCapabilities => Ok(OperationResult::Capabilities(ctx.capabilities())),
        Operation::GetFirewallStatus => {
            let _guard = ctx.mutation_lock.lock().map_err(lock_error)?;
            firewall::status(ctx).map(OperationResult::FirewallStatus)
        }
        Operation::SetFirewallEnabled { enabled } => {
            let _guard = ctx.mutation_lock.lock().map_err(lock_error)?;
            firewall::set_enabled(ctx, *enabled).map(OperationResult::FirewallStatus)
        }
        Operation::GetDnsStatus => {
            let _guard = ctx.mutation_lock.lock().map_err(lock_error)?;
            hosts::status(ctx).map(OperationResult::DnsStatus)
        }
        Operation::ApplyDnsBlocklist { domains, revision } => {
            let _guard = ctx.mutation_lock.lock().map_err(lock_error)?;
            hosts::apply(ctx, domains, *revision).map(OperationResult::DnsApplied)
        }
        Operation::GetVpnProfiles => vpn::profiles(ctx).map(OperationResult::VpnProfiles),
        Operation::ConnectVpn { name } => {
            let _guard = ctx.mutation_lock.lock().map_err(lock_error)?;
            vpn::connect(ctx, name).map(OperationResult::VpnProfile)
        }
        Operation::DisconnectVpn { name } => {
            let _guard = ctx.mutation_lock.lock().map_err(lock_error)?;
            vpn::disconnect(ctx, name).map(OperationResult::VpnProfile)
        }
        Operation::SetKillSwitch { enabled } => {
            let _guard = ctx.mutation_lock.lock().map_err(lock_error)?;
            vpn::set_kill_switch(ctx, *enabled).map(OperationResult::Ack)
        }
        Operation::SetVpnAutoconnect { name, enabled } => {
            let _guard = ctx.mutation_lock.lock().map_err(lock_error)?;
            vpn::set_autoconnect(ctx, name, *enabled).map(OperationResult::Ack)
        }
        Operation::GenerateWireguardKeys => {
            vpn::generate_keys(ctx).map(OperationResult::WireguardKeys)
        }
        Operation::WriteWireguardConfig { config } => {
            let _guard = ctx.mutation_lock.lock().map_err(lock_error)?;
            vpn::write_config(ctx, config).map(OperationResult::Ack)
        }
        Operation::WireguardUp { name } => {
            let _guard = ctx.mutation_lock.lock().map_err(lock_error)?;
            vpn::wireguard_up(ctx, name.as_deref()).map(OperationResult::Ack)
        }
        Operation::WireguardDown { name } => {
            let _guard = ctx.mutation_lock.lock().map_err(lock_error)?;
            vpn::wireguard_down(ctx, name.as_deref()).map(OperationResult::Ack)
        }
        Operation::GetWireguardTelemetry { name } => {
            vpn::telemetry(ctx, name.as_deref()).map(OperationResult::WireguardTelemetry)
        }
        Operation::GetServices => services::list(ctx).map(OperationResult::ServiceList),
        Operation::SetServiceStartup { name, enabled } => {
            let _guard = ctx.mutation_lock.lock().map_err(lock_error)?;
            services::set_startup(ctx, name, *enabled).map(OperationResult::ServiceState)
        }
        Operation::GetActiveConnections => {
            monitoring::connections(ctx).map(OperationResult::ActiveConnections)
        }
        Operation::GetOpenPorts => monitoring::open_ports(ctx).map(OperationResult::OpenPorts),
        Operation::GetSshAuthFailures { window_minutes } => {
            monitoring::ssh_auth_failures(ctx, *window_minutes)
                .map(OperationResult::SshAuthFailures)
        }
    }
}

pub fn lock_error<T>(_: T) -> ProtocolError {
    ProtocolError::OperationFailed("internal state lock was poisoned".to_string())
}
