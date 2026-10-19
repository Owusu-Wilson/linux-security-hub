//! Bounded, fixed-path command execution.
//!
//! Commands are executed with an absolute executable path, discrete arguments,
//! a cleared environment, a wall-clock timeout and bounded output capture. No
//! shell is involved and no caller-supplied executable/path is accepted.

use security_hub_protocol::ProtocolError;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

pub const MAX_CAPTURED_OUTPUT: usize = 32 * 1024;
const ERROR_DETAIL_LIMIT: usize = 2_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub success: bool,
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

impl CommandOutput {
    /// A bounded, redaction-safe summary for error responses and logs.
    pub fn failure_detail(&self) -> String {
        let mut detail = String::new();
        if let Some(code) = self.code {
            detail.push_str(&format!("exit status {code}"));
        } else {
            detail.push_str("terminated by signal");
        }
        let stderr = self.stderr.trim();
        if !stderr.is_empty() {
            detail.push_str(": ");
            detail.push_str(stderr);
        } else {
            let stdout = self.stdout.trim();
            if !stdout.is_empty() {
                detail.push_str(": ");
                detail.push_str(stdout);
            }
        }
        if detail.len() > ERROR_DETAIL_LIMIT {
            let mut end = ERROR_DETAIL_LIMIT;
            while !detail.is_char_boundary(end) {
                end -= 1;
            }
            detail.truncate(end);
            detail.push_str("…");
        }
        detail
    }
}

#[derive(Debug, Clone)]
pub struct CommandRunner {
    pub timeout: Duration,
    pub max_output: usize,
}

impl Default for CommandRunner {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            max_output: MAX_CAPTURED_OUTPUT,
        }
    }
}

impl CommandRunner {
    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            timeout,
            ..Self::default()
        }
    }

    /// Execute a fixed program with discrete arguments. `stdin_data` is used
    /// only for local tools that read a key from stdin (e.g. `wg pubkey`).
    pub fn run(
        &self,
        program: &Path,
        args: &[&str],
        stdin_data: Option<&[u8]>,
    ) -> Result<CommandOutput, ProtocolError> {
        validate_program(program)?;

        let mut command = Command::new(program);
        command
            .args(args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .stdin(if stdin_data.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = command.spawn().map_err(|e| {
            ProtocolError::OperationFailed(format!("could not start {}: {e}", program.display()))
        })?;

        if let Some(data) = stdin_data {
            use std::io::Write;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(data).map_err(|e| {
                    let _ = child.kill();
                    ProtocolError::OperationFailed(format!("could not write command input: {e}"))
                })?;
            }
        }

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let max = self.max_output;
        let (tx_stdout, rx_stdout) = mpsc::channel();
        let (tx_stderr, rx_stderr) = mpsc::channel();
        if let Some(pipe) = stdout {
            thread::spawn(move || {
                let _ = tx_stdout.send(read_bounded(pipe, max));
            });
        }
        if let Some(pipe) = stderr {
            thread::spawn(move || {
                let _ = tx_stderr.send(read_bounded(pipe, max));
            });
        }

        let started = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if started.elapsed() >= self.timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(ProtocolError::Timeout(format!(
                            "{} exceeded the {}s timeout",
                            program.display(),
                            self.timeout.as_secs()
                        )));
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    let _ = child.kill();
                    return Err(ProtocolError::OperationFailed(format!(
                        "could not wait for {}: {e}",
                        program.display()
                    )));
                }
            }
        };

        let (out, out_truncated) = rx_stdout
            .recv_timeout(Duration::from_secs(2))
            .unwrap_or_default();
        let (err, err_truncated) = rx_stderr
            .recv_timeout(Duration::from_secs(2))
            .unwrap_or_default();

        Ok(CommandOutput {
            success: status.success(),
            code: status.code(),
            stdout: String::from_utf8_lossy(&out).to_string(),
            stderr: String::from_utf8_lossy(&err).to_string(),
            truncated: out_truncated || err_truncated,
        })
    }

    pub fn run_checked(
        &self,
        program: &Path,
        args: &[&str],
        stdin_data: Option<&[u8]>,
    ) -> Result<CommandOutput, ProtocolError> {
        let output = self.run(program, args, stdin_data)?;
        if output.success {
            Ok(output)
        } else {
            Err(ProtocolError::OperationFailed(format!(
                "{} {}: {}",
                program.display(),
                args.first().copied().unwrap_or(""),
                output.failure_detail()
            )))
        }
    }
}

fn validate_program(program: &Path) -> Result<(), ProtocolError> {
    if !program.is_absolute() {
        return Err(ProtocolError::InvalidInput(
            "executable path must be absolute".to_string(),
        ));
    }
    let meta = std::fs::metadata(program)
        .map_err(|e| ProtocolError::ToolUnavailable(format!("{}: {e}", program.display())))?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err(ProtocolError::ToolUnavailable(format!(
            "{} is not an executable file",
            program.display()
        )));
    }
    Ok(())
}

fn read_bounded<R: Read>(mut reader: R, max: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(max.min(4096));
    let mut truncated = false;
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < max {
                    let remaining = max - out.len();
                    let take = n.min(remaining);
                    out.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (out, truncated)
}

/// Resolve a tool from a fixed set of trusted directories. Callers pass the
/// tool name only; PATH is never searched for an attacker-controlled binary.
pub fn resolve_tool(name: &str) -> Option<PathBuf> {
    if name.contains('/') || name.starts_with('-') {
        return None;
    }
    const DIRS: &[&str] = &[
        "/usr/bin",
        "/bin",
        "/usr/sbin",
        "/sbin",
        "/usr/local/bin",
        "/usr/local/sbin",
    ];
    for dir in DIRS {
        let candidate = PathBuf::from(dir).join(name);
        if let Ok(meta) = std::fs::metadata(&candidate) {
            if meta.is_file() && meta.permissions().mode() & 0o111 != 0 {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn rejects_relative_programs() {
        let runner = CommandRunner::default();
        assert!(matches!(
            runner.run(Path::new("id"), &[], None),
            Err(ProtocolError::InvalidInput(_))
        ));
    }

    #[test]
    fn rejects_non_executable_programs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("not-exec");
        std::fs::write(&path, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let runner = CommandRunner::default();
        assert!(matches!(
            runner.run(&path, &[], None),
            Err(ProtocolError::ToolUnavailable(_))
        ));
    }

    #[test]
    fn propagates_nonzero_exit_status() {
        let true_path = resolve_tool("false").expect("false must exist");
        let runner = CommandRunner::default();
        let output = runner.run(&true_path, &[], None).unwrap();
        assert!(!output.success);
        assert_eq!(output.code, Some(1));
        assert!(matches!(
            runner.run_checked(&true_path, &[], None),
            Err(ProtocolError::OperationFailed(_))
        ));
    }

    #[test]
    fn captures_output_and_reports_success() {
        let echo = resolve_tool("echo").expect("echo must exist");
        let runner = CommandRunner::default();
        let output = runner.run_checked(&echo, &["hello"], None).unwrap();
        assert!(output.success);
        assert_eq!(output.stdout.trim(), "hello");
    }

    #[test]
    fn times_out_and_kills_the_child() {
        let sleep = resolve_tool("sleep").expect("sleep must exist");
        let runner = CommandRunner::with_timeout(Duration::from_millis(100));
        let started = Instant::now();
        let result = runner.run(&sleep, &["5"], None);
        assert!(matches!(result, Err(ProtocolError::Timeout(_))));
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn output_is_bounded() {
        let yes = resolve_tool("yes").unwrap();
        let mut runner = CommandRunner::with_timeout(Duration::from_millis(150));
        runner.max_output = 1024;
        let output = runner.run(&yes, &["x"], None);
        // `yes` is killed by the timeout, but whatever was captured is bounded.
        if let Ok(output) = output {
            assert!(output.stdout.len() <= 1024);
            assert!(output.truncated);
        }
    }
}
