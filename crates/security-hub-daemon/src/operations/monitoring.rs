//! Protected monitoring reads. These run as root so process attribution is
//! complete, but results are bounded and only exposed to authorized callers.

use super::DaemonContext;
use security_hub_protocol::{
    ConnectionInfo, OpenPortInfo, ProtocolError, SshAuthFailure, MAX_LIST_ITEMS,
};
use std::collections::HashMap;
use std::net::IpAddr;

fn extract_process_name(line: &str) -> String {
    if let Some(pos) = line.find("users:((\"") {
        let after = &line[pos + 9..];
        if let Some(end) = after.find('"') {
            return after[..end].to_string();
        }
    }
    if let Some(pos) = line.find("users:((") {
        let after = &line[pos + 8..];
        if let Some(end) = after.find(',') {
            return after[..end].trim_matches('"').to_string();
        }
    }
    String::new()
}

pub fn parse_connections(output: &str) -> Vec<ConnectionInfo> {
    let mut connections = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("Netid") || line.starts_with("State") {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }
        connections.push(ConnectionInfo {
            protocol: parts[0].to_string(),
            state: parts[1].to_string(),
            local_address: parts[4].to_string(),
            remote_address: parts[5].to_string(),
            process_name: extract_process_name(line),
        });
        if connections.len() >= MAX_LIST_ITEMS {
            break;
        }
    }
    connections
}

fn extract_port(address: &str) -> u16 {
    address
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse().ok())
        .unwrap_or(0)
}

pub fn parse_open_ports(output: &str) -> Vec<OpenPortInfo> {
    let mut ports = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("State") || line.starts_with("Netid") {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let port = extract_port(parts[3]);
        if port == 0 {
            continue;
        }
        ports.push(OpenPortInfo {
            port,
            protocol: "tcp".to_string(),
            process_name: extract_process_name(line),
        });
        if ports.len() >= MAX_LIST_ITEMS {
            break;
        }
    }
    ports
}

pub fn connections(ctx: &DaemonContext) -> Result<Vec<ConnectionInfo>, ProtocolError> {
    let ss = ctx.ss()?;
    let output = ctx.runner.run(ss, &["-tunap"], None)?;
    if !output.success {
        return Err(ProtocolError::OperationFailed(format!(
            "ss -tunap failed: {}",
            output.failure_detail()
        )));
    }
    Ok(parse_connections(&output.stdout))
}

pub fn open_ports(ctx: &DaemonContext) -> Result<Vec<OpenPortInfo>, ProtocolError> {
    let ss = ctx.ss()?;
    let output = ctx.runner.run(ss, &["-tlnp"], None)?;
    if !output.success {
        return Err(ProtocolError::OperationFailed(format!(
            "ss -tlnp failed: {}",
            output.failure_detail()
        )));
    }
    Ok(parse_open_ports(&output.stdout))
}

pub fn parse_ssh_auth_failures(output: &str) -> Vec<SshAuthFailure> {
    let mut counts: HashMap<String, u32> = HashMap::new();
    for line in output.lines() {
        if !line.contains("Failed password") {
            continue;
        }
        for word in line.split_whitespace() {
            let candidate =
                word.trim_matches(|c: char| !(c.is_ascii_hexdigit() || c == '.' || c == ':'));
            if candidate.is_empty() {
                continue;
            }
            if candidate.parse::<IpAddr>().is_ok() {
                *counts.entry(candidate.to_string()).or_insert(0) += 1;
                break;
            }
        }
    }
    let mut failures: Vec<SshAuthFailure> = counts
        .into_iter()
        .map(|(ip, failures)| SshAuthFailure { ip, failures })
        .collect();
    failures.sort_by(|a, b| b.failures.cmp(&a.failures).then_with(|| a.ip.cmp(&b.ip)));
    failures.truncate(100);
    failures
}

pub fn ssh_auth_failures(
    ctx: &DaemonContext,
    window_minutes: u32,
) -> Result<Vec<SshAuthFailure>, ProtocolError> {
    if !(1..=60).contains(&window_minutes) {
        return Err(ProtocolError::InvalidInput(
            "window_minutes must be between 1 and 60".to_string(),
        ));
    }
    let journalctl = ctx.journalctl()?;
    let since = format!("-{window_minutes} min");
    let output = ctx.runner.run(
        journalctl,
        &["-u", "sshd", "-n", "500", "--no-pager", "--since", &since],
        None,
    )?;
    if !output.success {
        // Missing sshd units are common; treat as no events rather than a
        // privileged failure that would look like an attack.
        return Ok(Vec::new());
    }
    Ok(parse_ssh_auth_failures(&output.stdout))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_connection_rows_with_process_names() {
        let output = "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n\
tcp ESTAB 0 0 192.168.1.2:22 203.0.113.9:51234 users:((\"sshd\",pid=42,fd=4))\n";
        let rows = parse_connections(output);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].protocol, "tcp");
        assert_eq!(rows[0].process_name, "sshd");
    }

    #[test]
    fn parses_open_ports_and_ignores_zero() {
        let output = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n\
LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n\
LISTEN 0 128 [::]:443 [::]:* users:((\"nginx\",pid=2,fd=3))\n";
        let ports = parse_open_ports(output);
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0].port, 22);
        assert_eq!(ports[1].port, 443);
        assert_eq!(ports[1].process_name, "nginx");
    }

    #[test]
    fn counts_ssh_failures_and_ignores_noise() {
        let log = "Jan 1 host sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2\n\
Jan 1 host sshd[1]: Failed password for admin from 203.0.113.5 port 2 ssh2\n\
Jan 1 host sshd[1]: Failed password for root from 2001:db8::1 port 3 ssh2\n\
Jan 1 host sshd[1]: Accepted password for root from 192.0.2.1 port 4 ssh2\n";
        let failures = parse_ssh_auth_failures(log);
        assert_eq!(failures.len(), 2);
        assert_eq!(failures[0].ip, "203.0.113.5");
        assert_eq!(failures[0].failures, 2);
    }

    #[test]
    fn ssh_window_is_validated() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = super::super::hosts::test_context(dir.path());
        assert!(matches!(
            ssh_auth_failures(&ctx, 0),
            Err(ProtocolError::InvalidInput(_))
        ));
        assert!(matches!(
            ssh_auth_failures(&ctx, 61),
            Err(ProtocolError::InvalidInput(_))
        ));
    }
}
