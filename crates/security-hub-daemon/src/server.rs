//! Unix-socket server: kernel peer credentials, per-request policy checks,
//! bounded framing, timeouts and concurrency limits.

use crate::operations::{dispatch, lock_error, DaemonContext};
use security_hub_protocol::{
    decode_frame, encode_frame, frame_len, OperationResult, ProtocolError, Request, Response,
    FRAME_HEADER_LEN, PROTOCOL_VERSION,
};
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;

pub const SYSTEM_SOCKET_PATH: &str = "/run/linux-security-hub/control.sock";
pub const SYSTEM_RUNTIME_DIR: &str = "/run/linux-security-hub";
pub const MAX_CONCURRENT_CONNECTIONS: usize = 32;
pub const MAX_REQUESTS_PER_CONNECTION: usize = 512;
pub const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub const OPERATION_TIMEOUT: Duration = Duration::from_secs(60);

pub struct ServerConfig {
    pub socket_path: PathBuf,
    pub context: Arc<DaemonContext>,
    pub max_connections: usize,
    pub require_root: bool,
}

impl ServerConfig {
    pub fn system(context: Arc<DaemonContext>) -> Self {
        Self {
            socket_path: PathBuf::from(SYSTEM_SOCKET_PATH),
            context,
            max_connections: MAX_CONCURRENT_CONNECTIONS,
            require_root: true,
        }
    }
}

pub async fn run(config: ServerConfig) -> Result<(), ProtocolError> {
    if config.require_root && unsafe { libc::geteuid() } != 0 {
        return Err(ProtocolError::Unavailable(
            "the privileged helper must run as root".to_string(),
        ));
    }

    let runtime_dir = config.socket_path.parent().ok_or_else(|| {
        ProtocolError::OperationFailed("socket path has no directory".to_string())
    })?;
    ensure_runtime_dir(runtime_dir)?;
    remove_stale_socket(&config.socket_path)?;

    let listener = UnixListener::bind(&config.socket_path).map_err(|e| {
        ProtocolError::OperationFailed(format!(
            "could not bind {}: {e}",
            config.socket_path.display()
        ))
    })?;
    // The socket is broadly connectable, but every request is authenticated
    // with SO_PEERCRED and authorized against root-owned policy.
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&config.socket_path, std::fs::Permissions::from_mode(0o666)).map_err(
        |e| ProtocolError::OperationFailed(format!("could not set socket permissions: {e}")),
    )?;

    journal(&format!(
        "listening socket={} uid={}",
        config.socket_path.display(),
        unsafe { libc::geteuid() }
    ));

    let semaphore = Arc::new(Semaphore::new(config.max_connections.max(1)));
    loop {
        let permit = match semaphore.clone().acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => break,
        };
        let (stream, _) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                journal(&format!("accept_error={e}"));
                continue;
            }
        };
        let ctx = Arc::clone(&config.context);
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle_connection(stream, ctx).await {
                journal(&format!("connection_error={}", sanitize(&e.message())));
            }
        });
    }
    Ok(())
}

fn ensure_runtime_dir(dir: &Path) -> Result<(), ProtocolError> {
    use std::os::unix::fs::PermissionsExt;
    if !dir.exists() {
        std::fs::create_dir_all(dir).map_err(|e| {
            ProtocolError::OperationFailed(format!(
                "could not create runtime directory {}: {e}",
                dir.display()
            ))
        })?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).map_err(|e| {
            ProtocolError::OperationFailed(format!("could not set runtime directory mode: {e}"))
        })?;
        if unsafe { libc::geteuid() } == 0 {
            std::os::unix::fs::chown(dir, Some(0), Some(0)).map_err(|e| {
                ProtocolError::OperationFailed(format!(
                    "could not set runtime directory owner: {e}"
                ))
            })?;
        }
    }
    Ok(())
}

fn remove_stale_socket(path: &Path) -> Result<(), ProtocolError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_socket() {
                std::fs::remove_file(path).map_err(|e| {
                    ProtocolError::OperationFailed(format!("could not remove stale socket: {e}"))
                })
            } else {
                Err(ProtocolError::OperationFailed(format!(
                    "{} exists and is not a socket; refusing to replace it",
                    path.display()
                )))
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ProtocolError::OperationFailed(format!(
            "could not inspect socket path: {e}"
        ))),
    }
}

async fn handle_connection(
    mut stream: UnixStream,
    ctx: Arc<DaemonContext>,
) -> Result<(), ProtocolError> {
    let peer_uid = stream
        .peer_cred()
        .map(|cred| cred.uid())
        .map_err(|e| ProtocolError::Unauthorized(format!("no peer credentials: {e}")))?;

    for _ in 0..MAX_REQUESTS_PER_CONNECTION {
        let request = match read_request(&mut stream).await {
            Ok(Some(request)) => request,
            Ok(None) => return Ok(()),
            Err(error) => {
                let _ = write_response(&mut stream, Response::err(0, error.clone())).await;
                return Err(error);
            }
        };
        let request_id = request.request_id;
        let started = Instant::now();

        if request.version != PROTOCOL_VERSION {
            let error = ProtocolError::VersionMismatch(security_hub_protocol::VersionMismatch {
                expected: PROTOCOL_VERSION,
                received: request.version,
            });
            journal_request(
                peer_uid,
                "?",
                "?",
                &request.request_id,
                Err(&error),
                started.elapsed(),
            );
            write_response(&mut stream, Response::err(request_id, error)).await?;
            return Ok(());
        }

        // Policy is re-read for every request so revocation applies to this
        // already-open connection. Identity comes only from the kernel.
        let username = match ctx.policy.authorize(peer_uid) {
            Ok(username) => username,
            Err(error) => {
                journal_request(
                    peer_uid,
                    "-",
                    request.operation.name(),
                    &request.request_id,
                    Err(&error),
                    started.elapsed(),
                );
                write_response(&mut stream, Response::err(request_id, error)).await?;
                return Ok(());
            }
        };

        let operation = request.operation.clone();
        let operation_name = operation.name();
        let context = Arc::clone(&ctx);
        let dispatched = tokio::time::timeout(
            OPERATION_TIMEOUT,
            tokio::task::spawn_blocking(move || dispatch(&context, &operation)),
        )
        .await;

        let result = match dispatched {
            Ok(Ok(Ok(result))) => Ok(result),
            Ok(Ok(Err(error))) => Err(error),
            Ok(Err(join)) => Err(ProtocolError::OperationFailed(format!(
                "operation task failed: {join}"
            ))),
            Err(_) => Err(ProtocolError::Timeout(format!(
                "{operation_name} exceeded the {}s timeout",
                OPERATION_TIMEOUT.as_secs()
            ))),
        };
        journal_request(
            peer_uid,
            &username,
            operation_name,
            &request.request_id,
            result.as_ref().map(|_| ()).map_err(|e| e),
            started.elapsed(),
        );

        let response = match result {
            Ok(result) => Response::ok(request_id, result),
            Err(error) => Response::err(request_id, error),
        };
        write_response(&mut stream, response).await?;
    }
    Ok(())
}

async fn read_request(stream: &mut UnixStream) -> Result<Option<Request>, ProtocolError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    let mut read = 0usize;
    while read < FRAME_HEADER_LEN {
        let chunk = tokio::time::timeout(REQUEST_READ_TIMEOUT, stream.read(&mut header[read..]))
            .await
            .map_err(|_| ProtocolError::Timeout("request header timed out".to_string()))?
            .map_err(|e| ProtocolError::Unavailable(format!("socket read failed: {e}")))?;
        if chunk == 0 {
            if read == 0 {
                return Ok(None);
            }
            return Err(ProtocolError::InvalidInput(
                "truncated frame header".to_string(),
            ));
        }
        read += chunk;
    }
    let len = frame_len(header)?;
    let mut body = vec![0u8; len];
    tokio::time::timeout(REQUEST_READ_TIMEOUT, stream.read_exact(&mut body))
        .await
        .map_err(|_| ProtocolError::Timeout("request body timed out".to_string()))?
        .map_err(|e| ProtocolError::InvalidInput(format!("truncated frame body: {e}")))?;
    decode_frame::<Request>(&body).map(Some)
}

async fn write_response(stream: &mut UnixStream, response: Response) -> Result<(), ProtocolError> {
    let frame = match encode_frame(&response) {
        Ok(frame) => frame,
        Err(_) => {
            // Never let an oversized payload suppress a bounded error.
            let fallback = Response::err(
                response.request_id,
                ProtocolError::OperationFailed(
                    "response exceeded the maximum frame size".to_string(),
                ),
            );
            encode_frame(&fallback).map_err(|e| {
                ProtocolError::OperationFailed(format!(
                    "could not encode fallback response: {}",
                    e.message()
                ))
            })?
        }
    };
    tokio::time::timeout(REQUEST_READ_TIMEOUT, stream.write_all(&frame))
        .await
        .map_err(|_| ProtocolError::Timeout("response write timed out".to_string()))?
        .map_err(|e| ProtocolError::Unavailable(format!("socket write failed: {e}")))?;
    tokio::time::timeout(REQUEST_READ_TIMEOUT, stream.flush())
        .await
        .map_err(|_| ProtocolError::Timeout("response flush timed out".to_string()))?
        .map_err(|e| ProtocolError::Unavailable(format!("socket flush failed: {e}")))?;
    Ok(())
}

fn sanitize(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(512)
        .collect()
}

fn journal(line: &str) {
    // stderr is captured by systemd-journald for the service.
    eprintln!("linux-security-hubd: {line}");
}

fn journal_request(
    uid: u32,
    username: &str,
    operation: &str,
    request_id: &u64,
    result: Result<(), &ProtocolError>,
    elapsed: Duration,
) {
    // Operation payloads are deliberately never logged; WireGuard keys and
    // configuration never reach the journal or responses for ordinary status.
    let outcome = match result {
        Ok(()) => "ok".to_string(),
        Err(error) => format!("error:{}", error.code()),
    };
    journal(&format!(
        "caller_uid={uid} user={username} op={operation} request_id={request_id} result={outcome} duration_ms={}",
        elapsed.as_millis()
    ));
}

#[allow(dead_code)]
pub fn success_ack(message: &str) -> OperationResult {
    OperationResult::Ack(security_hub_protocol::Ack {
        message: message.to_string(),
    })
}

#[allow(dead_code)]
pub fn lock_failure() -> ProtocolError {
    lock_error(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_redacts_control_characters() {
        assert_eq!(sanitize("a\nb\tc"), "a b c");
    }
}
