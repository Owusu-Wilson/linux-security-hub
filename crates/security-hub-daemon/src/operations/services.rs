//! Selected systemd service changes, constrained by a root-owned allowlist.

use super::DaemonContext;
use security_hub_protocol::{
    validate_service_name, ProtocolError, ServiceInfo, ServiceState, MAX_LIST_ITEMS,
};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

/// Parse the root-owned allowlist. One service per line; `#` comments allowed.
pub fn parse_allowlist(content: &str) -> Result<HashSet<String>, ProtocolError> {
    let mut allowed = HashSet::new();
    for line in content.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        validate_service_name(line)?;
        let normalized = if line.ends_with(".service") {
            line.to_string()
        } else {
            format!("{line}.service")
        };
        allowed.insert(normalized);
    }
    Ok(allowed)
}

pub fn load_allowlist(path: &Path) -> Result<HashSet<String>, ProtocolError> {
    if !path.exists() {
        // Missing allowlist means no service changes are authorized.
        return Ok(HashSet::new());
    }
    let meta = fs::symlink_metadata(path).map_err(|e| {
        ProtocolError::OperationFailed(format!("cannot inspect service allowlist: {e}"))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(ProtocolError::OperationFailed(
            "service allowlist must be a regular file".to_string(),
        ));
    }
    use std::os::unix::fs::MetadataExt;
    if unsafe { libc::geteuid() } == 0 && (meta.uid() != 0 || meta.mode() & 0o022 != 0) {
        return Err(ProtocolError::OperationFailed(
            "service allowlist must be root-owned and not group/world writable".to_string(),
        ));
    }
    let content = fs::read_to_string(path).map_err(|e| {
        ProtocolError::OperationFailed(format!("cannot read service allowlist: {e}"))
    })?;
    parse_allowlist(&content)
}

pub fn parse_service_unit_line(line: &str) -> Option<(String, String, String, String, String)> {
    let mut parts = line.split_whitespace();
    let unit = parts.next()?.to_string();
    let load = parts.next()?.to_string();
    let active = parts.next()?.to_string();
    let sub = parts.next()?.to_string();
    let description = parts.collect::<Vec<_>>().join(" ");
    Some((unit, load, active, sub, description))
}

fn enabled_units(ctx: &DaemonContext) -> Result<HashSet<String>, ProtocolError> {
    let systemctl = ctx.systemctl()?;
    let output = ctx.runner.run(
        systemctl,
        &[
            "list-unit-files",
            "--type=service",
            "--state=enabled",
            "--no-legend",
            "--no-pager",
        ],
        None,
    )?;
    if !output.success {
        return Err(ProtocolError::OperationFailed(format!(
            "could not list enabled services: {}",
            output.failure_detail()
        )));
    }
    Ok(output
        .stdout
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_string)
        .collect())
}

pub fn list(ctx: &DaemonContext) -> Result<Vec<ServiceInfo>, ProtocolError> {
    let systemctl = ctx.systemctl()?;
    let output = ctx.runner.run(
        systemctl,
        &[
            "list-units",
            "--type=service",
            "--all",
            "--plain",
            "--no-legend",
            "--no-pager",
        ],
        None,
    )?;
    if !output.success {
        return Err(ProtocolError::OperationFailed(format!(
            "could not list services: {}",
            output.failure_detail()
        )));
    }
    let enabled = enabled_units(ctx)?;
    let mut seen = HashSet::new();
    let mut services = Vec::new();
    for line in output.stdout.lines() {
        let Some((unit, load, active, sub, description)) = parse_service_unit_line(line.trim())
        else {
            continue;
        };
        if unit.ends_with("@.service") || !seen.insert(unit.clone()) {
            continue;
        }
        let name = unit.strip_suffix(".service").unwrap_or(&unit).to_string();
        services.push(ServiceInfo {
            name,
            description,
            load_state: load,
            active_state: active,
            sub_state: sub,
            enabled_at_startup: enabled.contains(&unit),
        });
        if services.len() >= MAX_LIST_ITEMS {
            break;
        }
    }
    Ok(services)
}

pub fn set_startup(
    ctx: &DaemonContext,
    name: &str,
    enabled: bool,
) -> Result<ServiceState, ProtocolError> {
    validate_service_name(name)?;
    let normalized = if name.ends_with(".service") {
        name.to_string()
    } else {
        format!("{name}.service")
    };
    let allowed = load_allowlist(&ctx.service_allowlist)?;
    if !allowed.contains(&normalized) {
        return Err(ProtocolError::Unauthorized(format!(
            "service {normalized} is not on the administrator allowlist"
        )));
    }
    let systemctl = ctx.systemctl()?;
    let action = if enabled { "enable" } else { "disable" };
    // `--` prevents option-like input from being interpreted by systemctl.
    let output = ctx
        .runner
        .run(systemctl, &[action, "--", &normalized], None)?;
    if !output.success {
        return Err(ProtocolError::OperationFailed(format!(
            "systemctl {action} {normalized} failed: {}",
            output.failure_detail()
        )));
    }
    let observed = ctx
        .runner
        .run(systemctl, &["is-enabled", "--", &normalized], None)?;
    Ok(ServiceState {
        name: normalized,
        enabled: observed.success && observed.stdout.trim() == "enabled",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_parsing_normalizes_and_rejects_bad_entries() {
        let allowed = parse_allowlist("# comment\nsshd\nfirewalld.service\n\n").unwrap();
        assert!(allowed.contains("sshd.service"));
        assert!(allowed.contains("firewalld.service"));
        assert!(parse_allowlist("--now").is_err());
        assert!(parse_allowlist("/etc/systemd/system/evil.service").is_err());
    }

    #[test]
    fn missing_allowlist_denies_everything() {
        let dir = tempfile::tempdir().unwrap();
        let allowed = load_allowlist(&dir.path().join("missing.allow")).unwrap();
        assert!(allowed.is_empty());
    }

    #[test]
    fn service_line_parser_keeps_description() {
        let line = "sshd.service loaded active running OpenSSH server daemon";
        let (unit, load, active, sub, description) = parse_service_unit_line(line).unwrap();
        assert_eq!(unit, "sshd.service");
        assert_eq!(load, "loaded");
        assert_eq!(active, "active");
        assert_eq!(sub, "running");
        assert_eq!(description, "OpenSSH server daemon");
    }
}
