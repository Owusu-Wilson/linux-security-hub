//! Integration tests for managed DNS block updates.
//!
//! Every test uses a temporary fixture; nothing here touches the real
//! `/etc/hosts`, firewall or VPN configuration.

use security_hub_daemon::operations::hosts::{self, BEGIN_MARKER, END_MARKER};
use std::fs;
use std::os::unix::fs::PermissionsExt;

fn domain(value: &str) -> String {
    value.to_string()
}

#[test]
fn apply_preserves_unrelated_bytes_and_creates_backup() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = hosts::test_context(dir.path());
    let original = "127.0.0.1 localhost\n::1 localhost\n\n# administrator note\n10.0.0.5 nas.lan\n";
    fs::write(&ctx.hosts_path, original).unwrap();

    let result =
        hosts::apply(&ctx, &[domain("ads.example"), domain("tracker.example")], 1).unwrap();
    assert_eq!(result.managed_entries, 2);

    let updated = fs::read_to_string(&ctx.hosts_path).unwrap();
    for line in original.lines() {
        assert!(updated.contains(line), "lost unrelated line: {line}");
    }
    assert!(updated.contains("0.0.0.0 ads.example"));
    assert!(updated.contains("0.0.0.0 tracker.example"));
    assert_eq!(updated.matches(BEGIN_MARKER).count(), 1);
    assert_eq!(updated.matches(END_MARKER).count(), 1);

    // The backup holds the pre-change content and is root-readable only.
    let backup = fs::read_to_string(&ctx.hosts_backup_path).unwrap();
    assert_eq!(backup, original);
    let mode = fs::metadata(&ctx.hosts_backup_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    // The hosts file must not gain group/world write permission.
    let hosts_mode = fs::metadata(&ctx.hosts_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(hosts_mode & 0o022, 0);
}

#[test]
fn second_apply_replaces_only_the_managed_block() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = hosts::test_context(dir.path());
    fs::write(
        &ctx.hosts_path,
        "127.0.0.1 localhost\n192.168.1.10 printer\n",
    )
    .unwrap();

    hosts::apply(&ctx, &[domain("a.example"), domain("b.example")], 1).unwrap();
    hosts::apply(&ctx, &[domain("b.example")], 2).unwrap();

    let updated = fs::read_to_string(&ctx.hosts_path).unwrap();
    assert!(updated.contains("127.0.0.1 localhost"));
    assert!(updated.contains("192.168.1.10 printer"));
    assert!(updated.contains("0.0.0.0 b.example"));
    assert!(!updated.contains("0.0.0.0 a.example"));
}

#[test]
fn external_edit_is_detected_and_preserved() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = hosts::test_context(dir.path());
    fs::write(&ctx.hosts_path, "127.0.0.1 localhost\n").unwrap();
    hosts::apply(&ctx, &[domain("a.example")], 1).unwrap();

    let mut edited = fs::read_to_string(&ctx.hosts_path).unwrap();
    edited.push_str("172.16.0.2 backup-nas\n");
    fs::write(&ctx.hosts_path, edited).unwrap();

    assert!(hosts::status(&ctx).unwrap().external_changes_detected);
    hosts::apply(&ctx, &[domain("b.example")], 2).unwrap();
    let updated = fs::read_to_string(&ctx.hosts_path).unwrap();
    assert!(updated.contains("172.16.0.2 backup-nas"));
    assert!(updated.contains("0.0.0.0 b.example"));
}

#[test]
fn status_check_never_modifies_hosts_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = hosts::test_context(dir.path());
    let original = "127.0.0.1 localhost\n# keep exactly\n";
    fs::write(&ctx.hosts_path, original).unwrap();

    let status = hosts::status(&ctx).unwrap();
    assert_eq!(status.managed_entries, 0);
    assert_eq!(fs::read_to_string(&ctx.hosts_path).unwrap(), original);
    assert!(!ctx.hosts_backup_path.exists());
}

#[test]
fn malformed_domains_and_symlinks_are_rejected_without_effects() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = hosts::test_context(dir.path());
    fs::write(&ctx.hosts_path, "127.0.0.1 localhost\n").unwrap();

    for bad in [
        "evil.example\n0.0.0.0 x",
        "evil.example # note",
        "../escape",
        "",
    ] {
        assert!(
            hosts::apply(&ctx, &[domain(bad)], 1).is_err(),
            "accepted {bad:?}"
        );
    }
    assert_eq!(
        fs::read_to_string(&ctx.hosts_path).unwrap(),
        "127.0.0.1 localhost\n"
    );

    let real = dir.path().join("real-hosts");
    fs::write(&real, "127.0.0.1 localhost\n").unwrap();
    let link = dir.path().join("linked-hosts");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let mut linked_ctx = hosts::test_context(dir.path());
    linked_ctx.hosts_path = link;
    assert!(hosts::apply(&linked_ctx, &[domain("ads.example")], 1).is_err());
    assert_eq!(fs::read_to_string(&real).unwrap(), "127.0.0.1 localhost\n");
}
