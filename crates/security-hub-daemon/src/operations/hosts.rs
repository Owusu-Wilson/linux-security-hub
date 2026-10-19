//! Managed `/etc/hosts` block updates.
//!
//! Only an explicitly delimited application-managed block is replaced. All
//! unrelated bytes are preserved. Writes go through a securely-created
//! temporary file in the same directory, are flushed, and atomically replace
//! the target. A root-readable backup is retained before every change.

use super::{DaemonContext, SYSTEM_STATE_DIR};
use security_hub_protocol::{validate_domain, DnsApplied, DnsStatus, ProtocolError};
use serde::{Deserialize, Serialize};
use std::collections::hash_map::DefaultHasher;
use std::fs::{self, File, OpenOptions};
use std::hash::{Hash, Hasher};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const BEGIN_MARKER: &str = "# BEGIN linux-security-hub managed block (do not edit)";
pub const END_MARKER: &str = "# END linux-security-hub managed block";
const LEGACY_MARKER: &str = "# lsc-managed";
const MAX_DOMAINS: usize = 20_000;

#[derive(Debug, Clone, Default)]
pub struct HostsState {
    pub last_written_hash: Option<u64>,
    pub revision: u64,
    pub external_changes_detected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedHostsState {
    last_written_hash: Option<u64>,
    revision: u64,
}

fn current_euid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

fn hash_bytes(bytes: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}

fn line_is(line: &str, marker: &str) -> bool {
    line.trim_end_matches(['\r', '\n']) == marker
}

/// Replace the managed block, preserving everything else byte-for-byte.
pub fn splice_managed_block(content: &str, domains: &[String]) -> Result<String, ProtocolError> {
    let mut base = String::with_capacity(content.len());
    let mut in_block = false;
    let mut saw_block = false;

    for line in content.split_inclusive('\n') {
        if !in_block && line_is(line, BEGIN_MARKER) {
            if saw_block {
                return Err(ProtocolError::OperationFailed(
                    "duplicate managed hosts block".to_string(),
                ));
            }
            saw_block = true;
            in_block = true;
            continue;
        }
        if in_block {
            if line_is(line, END_MARKER) {
                in_block = false;
                continue;
            }
            // Never allow an unterminated block to swallow unrelated content.
            if line_is(line, BEGIN_MARKER) {
                return Err(ProtocolError::OperationFailed(
                    "nested managed hosts marker".to_string(),
                ));
            }
            continue;
        }
        if line_is(line, END_MARKER) {
            return Err(ProtocolError::OperationFailed(
                "managed hosts end marker without a begin marker".to_string(),
            ));
        }
        // Migrate the legacy inline entries created by older releases.
        if line.contains(LEGACY_MARKER) {
            continue;
        }
        base.push_str(line);
    }

    if in_block {
        return Err(ProtocolError::OperationFailed(
            "managed hosts block has no end marker".to_string(),
        ));
    }

    if !base.is_empty() && !base.ends_with('\n') {
        base.push('\n');
    }

    if !domains.is_empty() {
        base.push_str(BEGIN_MARKER);
        base.push('\n');
        for domain in domains {
            base.push_str("0.0.0.0 ");
            base.push_str(domain);
            base.push('\n');
        }
        base.push_str(END_MARKER);
        base.push('\n');
    }
    Ok(base)
}

/// Validate, deduplicate and sort domains for deterministic writes.
pub fn normalize_domains(domains: &[String]) -> Result<Vec<String>, ProtocolError> {
    if domains.len() > MAX_DOMAINS {
        return Err(ProtocolError::InvalidInput(format!(
            "at most {MAX_DOMAINS} domains may be applied at once"
        )));
    }
    let mut normalized = Vec::with_capacity(domains.len());
    for domain in domains {
        let domain = domain.trim().to_ascii_lowercase();
        validate_domain(&domain)?;
        normalized.push(domain);
    }
    normalized.sort();
    normalized.dedup();
    Ok(normalized)
}

fn read_hosts(path: &Path) -> Result<String, ProtocolError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        ProtocolError::OperationFailed(format!("cannot inspect {}: {e}", path.display()))
    })?;
    if meta.file_type().is_symlink() {
        return Err(ProtocolError::OperationFailed(format!(
            "{} is a symlink; refusing to modify it",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(ProtocolError::OperationFailed(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            ProtocolError::OperationFailed(format!("cannot open {}: {e}", path.display()))
        })?;
    if !file.metadata().map(|m| m.is_file()).unwrap_or(false) {
        return Err(ProtocolError::OperationFailed(format!(
            "{} changed type while being opened",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|e| {
        ProtocolError::OperationFailed(format!("cannot read {}: {e}", path.display()))
    })?;
    String::from_utf8(bytes).map_err(|_| {
        ProtocolError::OperationFailed(format!(
            "{} is not valid UTF-8; refusing to rewrite it",
            path.display()
        ))
    })
}

fn ensure_state_dir(dir: &Path) -> Result<(), ProtocolError> {
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|e| {
            ProtocolError::OperationFailed(format!(
                "cannot create state directory {}: {e}",
                dir.display()
            ))
        })?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            ProtocolError::OperationFailed(format!("cannot set state directory mode: {e}"))
        })?;
        if current_euid() == 0 {
            std::os::unix::fs::chown(dir, Some(0), Some(0)).map_err(|e| {
                ProtocolError::OperationFailed(format!("cannot set state directory owner: {e}"))
            })?;
        }
    }
    Ok(())
}

fn write_backup(ctx: &DaemonContext, content: &str) -> Result<(), ProtocolError> {
    if let Some(dir) = ctx.hosts_backup_path.parent() {
        ensure_state_dir(dir)?;
    }
    let dir = ctx
        .hosts_backup_path
        .parent()
        .unwrap_or_else(|| Path::new("/var/lib"));
    let tmp = unique_temp_path(dir, ".hosts.backup");
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
            .map_err(|e| {
                ProtocolError::OperationFailed(format!("cannot create hosts backup: {e}"))
            })?;
        file.write_all(content.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|e| {
                let _ = fs::remove_file(&tmp);
                ProtocolError::OperationFailed(format!("cannot write hosts backup: {e}"))
            })?;
    }
    if current_euid() == 0 {
        let _ = std::os::unix::fs::chown(&tmp, Some(0), Some(0));
    }
    fs::rename(&tmp, &ctx.hosts_backup_path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        ProtocolError::OperationFailed(format!("cannot install hosts backup: {e}"))
    })?;
    Ok(())
}

fn unique_temp_path(dir: &Path, prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    dir.join(format!("{prefix}-{}-{nanos}.tmp", std::process::id()))
}

/// Atomically replace `path` with `content`, preserving safe metadata.
fn atomic_write(path: &Path, content: &str) -> Result<(), ProtocolError> {
    let dir = path.parent().ok_or_else(|| {
        ProtocolError::OperationFailed("hosts path has no parent directory".to_string())
    })?;
    let existing_meta = fs::symlink_metadata(path).map_err(|e| {
        ProtocolError::OperationFailed(format!("cannot inspect {}: {e}", path.display()))
    })?;
    if existing_meta.file_type().is_symlink() || !existing_meta.is_file() {
        return Err(ProtocolError::OperationFailed(
            "refusing to replace a non-regular hosts file".to_string(),
        ));
    }
    let mode = existing_meta.mode() & 0o777;
    // Never preserve group/world write bits on /etc/hosts.
    let safe_mode = mode & !0o022 | 0o400;

    let tmp = unique_temp_path(dir, ".hosts.lsh");
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
            .map_err(|e| {
                ProtocolError::OperationFailed(format!("cannot create temporary hosts file: {e}"))
            })?;
        file.write_all(content.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|e| {
                let _ = fs::remove_file(&tmp);
                ProtocolError::OperationFailed(format!("cannot write temporary hosts file: {e}"))
            })?;
    }
    let prepared = (|| -> Result<(), ProtocolError> {
        fs::set_permissions(&tmp, fs::Permissions::from_mode(safe_mode))
            .map_err(|e| ProtocolError::OperationFailed(format!("cannot set hosts mode: {e}")))?;
        // Repair legacy ownership (older builds chowned /etc/hosts to a user).
        if current_euid() == 0 {
            std::os::unix::fs::chown(&tmp, Some(0), Some(0)).map_err(|e| {
                ProtocolError::OperationFailed(format!("cannot set hosts owner: {e}"))
            })?;
        }
        fs::rename(&tmp, path).map_err(|e| {
            ProtocolError::OperationFailed(format!("cannot atomically replace hosts file: {e}"))
        })?;
        if let Ok(dir_file) = File::open(dir) {
            let _ = dir_file.sync_all();
        }
        Ok(())
    })();
    if prepared.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    prepared
}

fn count_managed_entries(content: &str) -> u32 {
    let mut count = 0;
    let mut in_block = false;
    for line in content.lines() {
        if line_is(line, BEGIN_MARKER) {
            in_block = true;
        } else if line_is(line, END_MARKER) {
            in_block = false;
        } else if in_block && line.trim_start().starts_with("0.0.0.0 ") {
            count += 1;
        }
    }
    count
}

fn load_persisted(path: &Path) -> Option<PersistedHostsState> {
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn status(ctx: &DaemonContext) -> Result<DnsStatus, ProtocolError> {
    let content = read_hosts(&ctx.hosts_path)?;
    let hash = hash_bytes(content.as_bytes());
    let mut state = ctx.hosts_state.lock().map_err(super::lock_error)?;

    if state.last_written_hash.is_none() {
        if let Some(persisted) = load_persisted(&ctx.hosts_state_path) {
            state.last_written_hash = persisted.last_written_hash;
            state.revision = persisted.revision;
        }
    }

    let external = state
        .last_written_hash
        .map(|expected| expected != hash)
        .unwrap_or(false);
    state.external_changes_detected = external;

    Ok(DnsStatus {
        managed_entries: count_managed_entries(&content),
        writable: current_euid() == 0,
        external_changes_detected: external,
    })
}

pub fn apply(
    ctx: &DaemonContext,
    domains: &[String],
    revision: u64,
) -> Result<DnsApplied, ProtocolError> {
    let domains = normalize_domains(domains)?;
    let content = read_hosts(&ctx.hosts_path)?;
    let current_hash = hash_bytes(content.as_bytes());

    let mut state = ctx.hosts_state.lock().map_err(super::lock_error)?;
    if state.last_written_hash.is_none() {
        if let Some(persisted) = load_persisted(&ctx.hosts_state_path) {
            state.last_written_hash = persisted.last_written_hash;
            state.revision = persisted.revision;
        }
    }
    let external = state
        .last_written_hash
        .map(|expected| expected != current_hash)
        .unwrap_or(false);
    state.external_changes_detected = external;

    let new_content = splice_managed_block(&content, &domains)?;

    // Always retain a backup of the pre-change file. If it cannot be written we
    // do not modify the hosts file.
    write_backup(ctx, &content)?;
    atomic_write(&ctx.hosts_path, &new_content)?;

    let new_hash = hash_bytes(new_content.as_bytes());
    state.last_written_hash = Some(new_hash);
    state.revision = revision;
    state.external_changes_detected = false;

    let persisted = PersistedHostsState {
        last_written_hash: Some(new_hash),
        revision,
    };
    if let Some(dir) = ctx.hosts_state_path.parent() {
        ensure_state_dir(dir)?;
    }
    if let Ok(bytes) = serde_json::to_vec(&persisted) {
        let _ = atomic_write_json(&ctx.hosts_state_path, &bytes);
    }

    Ok(DnsApplied {
        managed_entries: count_managed_entries(&new_content) as u32,
        revision,
    })
}

fn atomic_write_json(path: &Path, bytes: &[u8]) -> Result<(), ProtocolError> {
    let dir = path
        .parent()
        .ok_or_else(|| ProtocolError::OperationFailed("state path has no parent".to_string()))?;
    let tmp = unique_temp_path(dir, ".hosts-state");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(|e| ProtocolError::OperationFailed(format!("cannot create state file: {e}")))?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(&tmp);
            ProtocolError::OperationFailed(format!("cannot write state file: {e}"))
        })?;
    drop(file);
    if current_euid() == 0 {
        let _ = std::os::unix::fs::chown(&tmp, Some(0), Some(0));
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        ProtocolError::OperationFailed(format!("cannot install state file: {e}"))
    })?;
    Ok(())
}

/// Build a test context with temporary paths. Used by integration tests.
pub fn test_context(root: &Path) -> DaemonContext {
    let state = root.join("state");
    DaemonContext {
        runner: crate::runner::CommandRunner::default(),
        tools: super::Tools::detect(),
        policy: crate::auth::PolicyStore::new(root.join("access.json"), current_euid()),
        hosts_path: root.join("hosts"),
        hosts_backup_path: state.join("hosts.backup"),
        hosts_state_path: state.join("hosts-state.json"),
        hosts_state: std::sync::Mutex::new(HostsState::default()),
        service_allowlist: root.join("services.allow"),
        state_dir: state,
        wireguard_dir: root.join("wireguard"),
        mutation_lock: std::sync::Mutex::new(()),
    }
}

#[allow(dead_code)]
pub fn default_backup_path() -> PathBuf {
    PathBuf::from(SYSTEM_STATE_DIR).join("hosts.backup")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(value: &str) -> String {
        value.to_string()
    }

    #[test]
    fn preserves_unrelated_entries_when_replacing_block() {
        let original = "127.0.0.1 localhost\n# user note\n0.0.0.0 old.example\n\n";
        let next =
            splice_managed_block(original, &[s("ads.example"), s("tracker.example")]).unwrap();
        assert!(next.contains("127.0.0.1 localhost"));
        assert!(next.contains("# user note"));
        assert!(next.contains("0.0.0.0 ads.example"));
        assert!(next.contains("0.0.0.0 tracker.example"));
        assert!(next.contains("0.0.0.0 old.example"));
        let again = splice_managed_block(&next, &[s("ads.example")]).unwrap();
        assert_eq!(again.matches(BEGIN_MARKER).count(), 1);
        assert!(!again.contains("tracker.example"));
        assert!(again.contains("127.0.0.1 localhost"));
    }

    #[test]
    fn preserves_missing_trailing_newline() {
        let next = splice_managed_block("127.0.0.1 localhost", &[]).unwrap();
        assert_eq!(next, "127.0.0.1 localhost\n");
    }

    #[test]
    fn removes_legacy_managed_lines_without_losing_content() {
        let original =
            "127.0.0.1 localhost\n0.0.0.0 ads.example # lsc-managed 2024-01-01T00:00:00Z\n# keep\n";
        let next = splice_managed_block(original, &[]).unwrap();
        assert!(!next.contains("lsc-managed"));
        assert!(!next.contains("ads.example"));
        assert!(next.contains("127.0.0.1 localhost"));
        assert!(next.contains("# keep"));
    }

    #[test]
    fn rejects_malformed_blocks() {
        assert!(splice_managed_block(&format!("{BEGIN_MARKER}\n0.0.0.0 x.com\n"), &[]).is_err());
        assert!(splice_managed_block(&format!("{END_MARKER}\n"), &[]).is_err());
        assert!(splice_managed_block(
            &format!("{BEGIN_MARKER}\n{BEGIN_MARKER}\n{END_MARKER}\n"),
            &[]
        )
        .is_err());
    }

    #[test]
    fn domain_normalization_rejects_injection() {
        assert!(normalize_domains(&[s("evil.com\n0.0.0.0 x")]).is_err());
        assert!(normalize_domains(&[s("evil.com # comment")]).is_err());
        let normalized =
            normalize_domains(&[s("B.example"), s("a.example"), s("a.example")]).unwrap();
        assert_eq!(normalized, vec!["a.example", "b.example"]);
    }

    #[test]
    fn apply_writes_block_backup_and_state() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = test_context(dir.path());
        fs::write(&ctx.hosts_path, "127.0.0.1 localhost\n10.0.0.1 nas\n").unwrap();
        let result = apply(&ctx, &[s("ads.example")], 7).unwrap();
        assert_eq!(result.managed_entries, 1);
        let content = fs::read_to_string(&ctx.hosts_path).unwrap();
        assert!(content.contains("0.0.0.0 ads.example"));
        assert!(content.contains("10.0.0.1 nas"));
        let backup = fs::read_to_string(&ctx.hosts_backup_path).unwrap();
        assert!(backup.contains("10.0.0.1 nas"));
        assert!(!backup.contains(BEGIN_MARKER));
        let state = status(&ctx).unwrap();
        assert_eq!(state.managed_entries, 1);
        assert!(!state.external_changes_detected);
    }

    #[test]
    fn external_edit_is_detected_but_preserved_on_next_apply() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = test_context(dir.path());
        fs::write(&ctx.hosts_path, "127.0.0.1 localhost\n").unwrap();
        apply(&ctx, &[s("a.example")], 1).unwrap();
        let mut content = fs::read_to_string(&ctx.hosts_path).unwrap();
        content.push_str("192.168.1.1 printer\n");
        fs::write(&ctx.hosts_path, &content).unwrap();
        assert!(status(&ctx).unwrap().external_changes_detected);
        apply(&ctx, &[s("b.example")], 2).unwrap();
        let content = fs::read_to_string(&ctx.hosts_path).unwrap();
        assert!(content.contains("192.168.1.1 printer"));
        assert!(content.contains("0.0.0.0 b.example"));
        assert!(!content.contains("0.0.0.0 a.example"));
    }

    #[test]
    fn failed_write_leaves_target_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = test_context(dir.path());
        ctx.hosts_path = dir.path().join("missing").join("hosts");
        let result = apply(&ctx, &[s("ads.example")], 1);
        assert!(result.is_err());
        assert!(!ctx.hosts_path.exists());
    }

    #[test]
    fn symlink_target_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = test_context(dir.path());
        let real = dir.path().join("real-hosts");
        fs::write(&real, "127.0.0.1 localhost\n").unwrap();
        std::os::unix::fs::symlink(&real, &ctx.hosts_path).unwrap();
        assert!(read_hosts(&ctx.hosts_path).is_err());
        assert!(apply(&ctx, &[s("ads.example")], 1).is_err());
        assert_eq!(fs::read_to_string(&real).unwrap(), "127.0.0.1 localhost\n");
    }

    #[test]
    fn repeated_apply_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = test_context(dir.path());
        fs::write(&ctx.hosts_path, "127.0.0.1 localhost\n").unwrap();
        apply(&ctx, &[s("b.example"), s("a.example")], 1).unwrap();
        let first = fs::read_to_string(&ctx.hosts_path).unwrap();
        apply(&ctx, &[s("a.example"), s("b.example")], 2).unwrap();
        assert_eq!(first, fs::read_to_string(&ctx.hosts_path).unwrap());
    }

    #[test]
    fn ownership_is_repaired_without_content_loss() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = test_context(dir.path());
        fs::write(&ctx.hosts_path, "127.0.0.1 localhost\nkeep me\n").unwrap();
        #[cfg(unix)]
        if current_euid() == 0 {
            std::os::unix::fs::chown(&ctx.hosts_path, Some(12345), Some(12345)).unwrap();
        }
        apply(&ctx, &[s("ads.example")], 1).unwrap();
        let content = fs::read_to_string(&ctx.hosts_path).unwrap();
        assert!(content.contains("keep me"));
        if current_euid() == 0 {
            assert_eq!(fs::metadata(&ctx.hosts_path).unwrap().uid(), 0);
        }
    }
}
