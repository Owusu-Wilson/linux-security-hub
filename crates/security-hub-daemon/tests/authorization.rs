//! End-to-end authorization tests against a real Unix socket server.
//!
//! These tests use temporary policy/socket paths and the current user's UID;
//! they never touch `/etc/linux-security-hub`, `/etc/hosts`, or the firewall.

use security_hub_daemon::operations::hosts::test_context;
use security_hub_daemon::{run, ServerConfig};
use security_hub_protocol::{
    decode_frame, encode_frame, read_frame, write_frame, Operation, OperationResult, ProtocolError,
    Request, Response, MAX_FRAME_SIZE, PROTOCOL_VERSION,
};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn euid() -> u32 {
    unsafe { libc::geteuid() }
}

fn write_policy(path: &Path, users: &[(u32, &str)]) {
    if let Some(parent) = path.parent() {
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let entries: Vec<String> = users
        .iter()
        .map(|(uid, name)| format!(r#"{{"username":"{name}","uid":{uid}}}"#))
        .collect();
    let body = format!(r#"{{"version":1,"users":[{}]}}"#, entries.join(","));
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

async fn start(root: &Path) -> PathBuf {
    let socket = root.join("control.sock");
    let context = Arc::new(test_context(root));
    let config = ServerConfig {
        socket_path: socket.clone(),
        context,
        max_connections: 4,
        require_root: false,
    };
    tokio::spawn(async move {
        let _ = run(config).await;
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while !socket.exists() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(socket.exists(), "server did not create its socket");
    socket
}

fn call_raw(socket: &Path, request: &Request, extra: Option<&str>) -> Response {
    let mut stream = std::os::unix::net::UnixStream::connect(socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut body = serde_json::to_vec(request).unwrap();
    if let Some(extra) = extra {
        // Inject a forged identity field into the JSON object.
        let mut value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("uid".to_string(), serde_json::json!(extra));
        body = serde_json::to_vec(&value).unwrap();
    }
    let mut frame = Vec::new();
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    stream.write_all(&frame).unwrap();
    let response_body = read_frame(&mut stream).unwrap().expect("response frame");
    decode_frame(&response_body).unwrap()
}

fn call(socket: &Path, operation: Operation) -> Response {
    call_raw(
        socket,
        &Request {
            version: PROTOCOL_VERSION,
            request_id: 1,
            operation,
        },
        None,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authorized_peer_can_use_typed_operations() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("access.json"), b"").unwrap();
    write_policy(&dir.path().join("access.json"), &[(euid(), "tester")]);
    let socket = start(dir.path()).await;

    let response = call(&socket, Operation::Health);
    assert!(response.error.is_none(), "{:?}", response.error);
    match response.result.unwrap() {
        OperationResult::Health(health) => {
            assert_eq!(health.protocol_version, PROTOCOL_VERSION);
            assert_eq!(health.daemon_uid, euid());
        }
        other => panic!("unexpected result: {other:?}"),
    }

    let response = call(&socket, Operation::GetCapabilities);
    assert!(matches!(
        response.result,
        Some(OperationResult::Capabilities(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unenrolled_peer_receives_no_privileged_data() {
    let dir = tempfile::tempdir().unwrap();
    write_policy(
        &dir.path().join("access.json"),
        &[(euid().wrapping_add(1), "someone-else")],
    );
    let socket = start(dir.path()).await;

    let response = call(&socket, Operation::GetFirewallStatus);
    assert!(matches!(
        response.error,
        Some(ProtocolError::Unauthorized(_))
    ));
    assert!(response.result.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forged_uid_in_json_never_changes_identity() {
    let dir = tempfile::tempdir().unwrap();
    write_policy(
        &dir.path().join("access.json"),
        &[(euid().wrapping_add(7), "not-the-caller")],
    );
    let socket = start(dir.path()).await;

    let request = Request {
        version: PROTOCOL_VERSION,
        request_id: 9,
        operation: Operation::GetFirewallStatus,
    };
    let response = call_raw(&socket, &request, Some(&euid().to_string()));
    assert!(matches!(
        response.error,
        Some(ProtocolError::Unauthorized(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_and_oversized_frames_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    write_policy(&dir.path().join("access.json"), &[(euid(), "tester")]);
    let socket = start(dir.path()).await;

    let mut stream = std::os::unix::net::UnixStream::connect(&socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(b"\0\0\0\x07{\"x\":1}").unwrap();
    let body = read_frame(&mut stream).unwrap().unwrap();
    let response: Response = decode_frame(&body).unwrap();
    assert!(matches!(
        response.error,
        Some(ProtocolError::InvalidInput(_))
    ));

    let mut stream = std::os::unix::net::UnixStream::connect(&socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .write_all(&((MAX_FRAME_SIZE + 1) as u32).to_be_bytes())
        .unwrap();
    let body = read_frame(&mut stream).unwrap().unwrap();
    let response: Response = decode_frame(&body).unwrap();
    assert!(matches!(
        response.error,
        Some(ProtocolError::InvalidInput(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn protocol_version_mismatch_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    write_policy(&dir.path().join("access.json"), &[(euid(), "tester")]);
    let socket = start(dir.path()).await;

    let response = call(&socket, Operation::Health);
    assert!(response.error.is_none());
    let request = Request {
        version: PROTOCOL_VERSION + 1,
        request_id: 2,
        operation: Operation::Health,
    };
    let response = call_raw(&socket, &request, None);
    assert!(matches!(
        response.error,
        Some(ProtocolError::VersionMismatch(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocation_applies_to_an_open_connection() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("access.json");
    write_policy(&policy, &[(euid(), "tester")]);
    let socket = start(dir.path()).await;

    let mut stream = std::os::unix::net::UnixStream::connect(&socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let request = Request {
        version: PROTOCOL_VERSION,
        request_id: 1,
        operation: Operation::Health,
    };
    write_frame(&mut stream, &request).unwrap();
    let body = read_frame(&mut stream).unwrap().unwrap();
    let response: Response = decode_frame(&body).unwrap();
    assert!(response.error.is_none());

    write_policy(&policy, &[]);
    write_frame(&mut stream, &request).unwrap();
    let body = read_frame(&mut stream).unwrap().unwrap();
    let response: Response = decode_frame(&body).unwrap();
    assert!(matches!(
        response.error,
        Some(ProtocolError::Unauthorized(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_is_revalidated_on_every_request() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("access.json");
    write_policy(&policy, &[(euid(), "tester")]);
    let socket = start(dir.path()).await;

    let response = call(&socket, Operation::Health);
    assert!(response.error.is_none());

    // Make the policy group-writable; the next request must fail closed.
    std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o666)).unwrap();
    let response = call(&socket, Operation::Health);
    assert!(response.error.is_some());
}

#[test]
fn encoded_request_fits_the_frame_limit() {
    let request = Request {
        version: PROTOCOL_VERSION,
        request_id: 1,
        operation: Operation::ApplyDnsBlocklist {
            domains: (0..100).map(|i| format!("host{i}.example.com")).collect(),
            revision: 1,
        },
    };
    let frame = encode_frame(&request).unwrap();
    assert!(frame.len() - 4 <= MAX_FRAME_SIZE);
}
