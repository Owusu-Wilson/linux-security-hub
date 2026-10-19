//! Caller authorization for the privileged helper.
//!
//! Caller identity always comes from the kernel (`SO_PEERCRED`) and is never
//! read from request JSON. Policy is re-read for every request so revocation
//! applies to already-established connections. Missing, malformed or
//! insecurely-owned policy fails closed.

use security_hub_protocol::ProtocolError;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const POLICY_VERSION: u16 = 1;
pub const SYSTEM_POLICY_PATH: &str = "/etc/linux-security-hub/access.json";
pub const SYSTEM_POLICY_DIR: &str = "/etc/linux-security-hub";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolledUser {
    pub username: String,
    pub uid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub version: u16,
    pub users: Vec<EnrolledUser>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            version: POLICY_VERSION,
            users: Vec::new(),
        }
    }
}

/// Loads and validates an authorization policy.
///
/// `required_owner_uid` is `0` in production. Tests may use the current user so
/// they can create fixtures without root, but the ownership/mode checks are the
/// same code path.
#[derive(Debug, Clone)]
pub struct PolicyStore {
    path: PathBuf,
    required_owner_uid: u32,
}

impl PolicyStore {
    pub fn system() -> Self {
        Self {
            path: PathBuf::from(SYSTEM_POLICY_PATH),
            required_owner_uid: 0,
        }
    }

    pub fn new(path: impl Into<PathBuf>, required_owner_uid: u32) -> Self {
        Self {
            path: path.into(),
            required_owner_uid,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> Result<Policy, ProtocolError> {
        let meta = fs::symlink_metadata(&self.path).map_err(|e| {
            ProtocolError::Unavailable(format!(
                "authorization policy {} is not readable: {e}",
                self.path.display()
            ))
        })?;
        if meta.file_type().is_symlink() {
            return Err(ProtocolError::Unavailable(
                "authorization policy must not be a symlink".to_string(),
            ));
        }
        if !meta.is_file() {
            return Err(ProtocolError::Unavailable(
                "authorization policy must be a regular file".to_string(),
            ));
        }
        if meta.uid() != self.required_owner_uid {
            return Err(ProtocolError::Unavailable(format!(
                "authorization policy must be owned by uid {}",
                self.required_owner_uid
            )));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(ProtocolError::Unavailable(
                "authorization policy must not be writable by group or others".to_string(),
            ));
        }
        if let Some(parent) = self.path.parent() {
            if let Ok(parent_meta) = fs::symlink_metadata(parent) {
                if parent_meta.is_dir()
                    && (parent_meta.uid() != self.required_owner_uid
                        || parent_meta.mode() & 0o022 != 0)
                {
                    return Err(ProtocolError::Unavailable(
                        "authorization policy directory must be root-owned and not writable by others"
                            .to_string(),
                    ));
                }
            }
        }
        let bytes = fs::read(&self.path).map_err(|e| {
            ProtocolError::Unavailable(format!("could not read authorization policy: {e}"))
        })?;
        parse_policy(&bytes)
    }

    /// Authorize a kernel-reported UID. Returns the enrolled username.
    pub fn authorize(&self, peer_uid: u32) -> Result<String, ProtocolError> {
        let policy = self.load()?;
        authorize_policy(&policy, peer_uid).ok_or_else(|| {
            ProtocolError::Unauthorized(format!(
                "uid {peer_uid} is not enrolled for Linux Security Hub"
            ))
        })
    }
}

/// Pure policy check, used both by the daemon and by tests.
pub fn authorize_policy(policy: &Policy, peer_uid: u32) -> Option<String> {
    if policy.version != POLICY_VERSION {
        return None;
    }
    policy
        .users
        .iter()
        .find(|user| user.uid == peer_uid)
        .map(|user| user.username.clone())
}

pub fn parse_policy(bytes: &[u8]) -> Result<Policy, ProtocolError> {
    let policy: Policy = serde_json::from_slice(bytes)
        .map_err(|e| ProtocolError::Unavailable(format!("malformed authorization policy: {e}")))?;
    if policy.version != POLICY_VERSION {
        return Err(ProtocolError::Unavailable(format!(
            "unsupported policy version {}",
            policy.version
        )));
    }
    Ok(policy)
}

fn current_euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

fn validate_username_shape(username: &str) -> Result<(), ProtocolError> {
    if username.is_empty() || username.len() > 32 {
        return Err(ProtocolError::InvalidInput(
            "username must be 1-32 characters".to_string(),
        ));
    }
    if username.starts_with('-') || username.starts_with('.') {
        return Err(ProtocolError::InvalidInput(
            "username must not start with '-' or '.'".to_string(),
        ));
    }
    if !username
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'$'))
    {
        return Err(ProtocolError::InvalidInput(
            "username contains invalid characters".to_string(),
        ));
    }
    Ok(())
}

/// Resolve a local account from `/etc/passwd`. Never trusts `USER`, `LOGNAME`
/// or frontend input for identity; this is an explicit administrator action.
pub fn lookup_local_user(username: &str) -> Result<EnrolledUser, ProtocolError> {
    validate_username_shape(username)?;
    let passwd = fs::read_to_string("/etc/passwd").map_err(|e| {
        ProtocolError::OperationFailed(format!("could not read local account database: {e}"))
    })?;
    for line in passwd.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 7 {
            continue;
        }
        if fields[0] != username {
            continue;
        }
        let uid: u32 = fields[2].parse().map_err(|_| {
            ProtocolError::OperationFailed(format!("account {username} has an invalid uid"))
        })?;
        if uid == 0 {
            return Err(ProtocolError::InvalidInput(
                "the root account cannot be enrolled".to_string(),
            ));
        }
        if matches!(
            fields[6],
            "/usr/sbin/nologin" | "/sbin/nologin" | "/bin/false" | "/usr/bin/false"
        ) {
            return Err(ProtocolError::InvalidInput(format!(
                "account {username} cannot log in"
            )));
        }
        return Ok(EnrolledUser {
            username: username.to_string(),
            uid,
        });
    }
    Err(ProtocolError::InvalidInput(format!(
        "no local account named {username}"
    )))
}

fn write_policy_atomic(store: &PolicyStore, policy: &Policy) -> Result<(), ProtocolError> {
    if current_euid() != 0 {
        return Err(ProtocolError::Unauthorized(
            "enrollment requires root".to_string(),
        ));
    }
    let dir = store.path.parent().ok_or_else(|| {
        ProtocolError::OperationFailed("policy path has no parent directory".to_string())
    })?;
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|e| {
            ProtocolError::OperationFailed(format!("could not create policy directory: {e}"))
        })?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).map_err(|e| {
            ProtocolError::OperationFailed(format!("could not set policy directory mode: {e}"))
        })?;
        chown_root(dir)?;
    }
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(".access.json.tmp-{}-{unique}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(policy)
        .map_err(|e| ProtocolError::OperationFailed(format!("could not encode policy: {e}")))?;
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| {
                ProtocolError::OperationFailed(format!("could not create policy temp file: {e}"))
            })?;
        file.write_all(&bytes)
            .and_then(|_| file.write_all(b"\n"))
            .and_then(|_| file.sync_all())
            .map_err(|e| {
                let _ = fs::remove_file(&tmp);
                ProtocolError::OperationFailed(format!("could not write policy: {e}"))
            })?;
    }
    chown_root(&tmp)?;
    fs::rename(&tmp, &store.path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        ProtocolError::OperationFailed(format!("could not replace policy atomically: {e}"))
    })?;
    if let Ok(dir_file) = fs::File::open(dir) {
        let _ = dir_file.sync_all();
    }
    Ok(())
}

fn chown_root(path: &Path) -> Result<(), ProtocolError> {
    std::os::unix::fs::chown(path, Some(0), Some(0))
        .map_err(|e| ProtocolError::OperationFailed(format!("could not set root ownership: {e}")))
}

/// Root-only enrollment. Updates policy atomically and preserves other users.
pub fn enroll(store: &PolicyStore, username: &str) -> Result<EnrolledUser, ProtocolError> {
    if current_euid() != 0 {
        return Err(ProtocolError::Unauthorized(
            "enrollment requires root".to_string(),
        ));
    }
    let user = lookup_local_user(username)?;
    let mut policy = match store.load() {
        Ok(policy) => policy,
        Err(ProtocolError::Unavailable(_)) if !store.path().exists() => Policy::default(),
        Err(e) => return Err(e),
    };
    policy.users.retain(|existing| existing.uid != user.uid);
    policy.users.push(user.clone());
    policy
        .users
        .sort_by(|a, b| a.uid.cmp(&b.uid).then_with(|| a.username.cmp(&b.username)));
    write_policy_atomic(store, &policy)?;
    Ok(user)
}

/// Root-only revocation, by username or numeric UID.
pub fn revoke(store: &PolicyStore, username_or_uid: &str) -> Result<bool, ProtocolError> {
    if current_euid() != 0 {
        return Err(ProtocolError::Unauthorized(
            "revocation requires root".to_string(),
        ));
    }
    let mut policy = store.load()?;
    let before = policy.users.len();
    if let Ok(uid) = username_or_uid.parse::<u32>() {
        policy.users.retain(|user| user.uid != uid);
    } else {
        policy.users.retain(|user| user.username != username_or_uid);
    }
    let changed = policy.users.len() != before;
    if changed {
        write_policy_atomic(store, &policy)?;
    }
    Ok(changed)
}

pub fn list_users(store: &PolicyStore) -> Result<Vec<EnrolledUser>, ProtocolError> {
    store.load().map(|policy| policy.users)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp_policy() -> (tempfile::TempDir, PolicyStore) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.json");
        fs::write(
            &path,
            br#"{"version":1,"users":[{"username":"alice","uid":1000}]}"#,
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let uid = current_euid();
        (dir, PolicyStore::new(path, uid))
    }

    #[test]
    fn enrolled_uid_is_authorized_and_others_are_not() {
        let (_dir, store) = temp_policy();
        assert_eq!(store.authorize(1000).unwrap(), "alice");
        assert!(matches!(
            store.authorize(1001),
            Err(ProtocolError::Unauthorized(_))
        ));
    }

    #[test]
    fn malformed_policy_fails_closed() {
        let (dir, store) = temp_policy();
        fs::write(store.path(), b"{not json").unwrap();
        let _ = dir;
        assert!(store.authorize(1000).is_err());
    }

    #[test]
    fn missing_policy_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let store = PolicyStore::new(dir.path().join("missing.json"), current_euid());
        assert!(store.authorize(1000).is_err());
    }

    #[test]
    fn world_writable_policy_is_rejected() {
        let (_dir, store) = temp_policy();
        fs::set_permissions(store.path(), fs::Permissions::from_mode(0o666)).unwrap();
        assert!(store.authorize(1000).is_err());
    }

    #[test]
    fn policy_is_rechecked_so_revocation_applies_to_open_connections() {
        let (_dir, store) = temp_policy();
        assert!(store.authorize(1000).is_ok());
        fs::write(store.path(), br#"{"version":1,"users":[]}"#).unwrap();
        assert!(matches!(
            store.authorize(1000),
            Err(ProtocolError::Unauthorized(_))
        ));
    }

    #[test]
    fn unknown_policy_version_fails_closed() {
        let (_dir, store) = temp_policy();
        fs::write(store.path(), br#"{"version":2,"users":[]}"#).unwrap();
        assert!(store.authorize(0).is_err());
    }

    #[test]
    fn username_shape_is_validated() {
        for bad in ["", "-root", "../root", "a b", "a;id", &"a".repeat(33)] {
            assert!(validate_username_shape(bad).is_err(), "{bad:?}");
        }
        assert!(validate_username_shape("wilson").is_ok());
        assert!(validate_username_shape("user.name").is_ok());
    }

    #[test]
    fn enrollment_requires_root() {
        if current_euid() == 0 {
            return;
        }
        let (_dir, store) = temp_policy();
        assert!(matches!(
            enroll(&store, "alice"),
            Err(ProtocolError::Unauthorized(_))
        ));
        assert!(matches!(
            revoke(&store, "alice"),
            Err(ProtocolError::Unauthorized(_))
        ));
    }
}
