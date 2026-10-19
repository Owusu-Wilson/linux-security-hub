//! UFW firewall status and toggling.
//!
//! UFW is always invoked non-interactively with fixed arguments. A successful
//! spawn is never treated as success: the exit status is checked and the state
//! is read back from `ufw status` before reporting it.

use super::{DaemonContext, DAEMON_VERSION};
use crate::runner::CommandOutput;
use security_hub_protocol::{FirewallStatus, ProtocolError};

pub fn parse_status(output: &str) -> Result<bool, ProtocolError> {
    for line in output.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("Status:") {
            return match rest.trim() {
                "active" => Ok(true),
                "inactive" => Ok(false),
                other => Err(ProtocolError::OperationFailed(format!(
                    "unexpected ufw status: {other}"
                ))),
            };
        }
    }
    Err(ProtocolError::OperationFailed(
        "ufw did not report a status".to_string(),
    ))
}

fn run_status(ctx: &DaemonContext) -> Result<bool, ProtocolError> {
    let ufw = ctx.ufw()?;
    let output = ctx.runner.run(ufw, &["status"], None)?;
    if !output.success {
        return Err(ProtocolError::OperationFailed(format!(
            "ufw status failed: {}",
            output.failure_detail()
        )));
    }
    parse_status(&output.stdout)
}

pub fn status(ctx: &DaemonContext) -> Result<FirewallStatus, ProtocolError> {
    Ok(FirewallStatus {
        enabled: run_status(ctx)?,
    })
}

pub fn set_enabled(ctx: &DaemonContext, enabled: bool) -> Result<FirewallStatus, ProtocolError> {
    let ufw = ctx.ufw()?;
    let action = if enabled { "enable" } else { "disable" };
    // `--force` makes enable/disable non-interactive. Never pass caller input.
    let output: CommandOutput = ctx.runner.run(ufw, &["--force", action], None)?;
    if !output.success {
        return Err(ProtocolError::OperationFailed(format!(
            "ufw {action} failed: {}",
            output.failure_detail()
        )));
    }

    // Read back the observed state. A mutation is only successful when the
    // system reports the requested state.
    let observed = run_status(ctx)?;
    if observed != enabled {
        return Err(ProtocolError::OperationFailed(format!(
            "ufw reported success but the firewall is still {}",
            if observed { "enabled" } else { "disabled" }
        )));
    }
    Ok(FirewallStatus { enabled: observed })
}

#[allow(dead_code)]
pub fn version() -> &'static str {
    DAEMON_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_active_and_inactive() {
        assert!(parse_status("Status: active\nLogging: on\n").unwrap());
        assert!(!parse_status("Status: inactive\n").unwrap());
    }

    #[test]
    fn rejects_missing_or_unknown_status() {
        assert!(parse_status("ERROR: You need to be root").is_err());
        assert!(parse_status("Status: half-open").is_err());
    }
}
