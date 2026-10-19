# Privileged Service Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Let an administrator approve installation and ongoing access once, then let authorized users operate Linux Security Hub without repeated elevation prompts.

**Architecture:** Keep the Tauri desktop application unprivileged. Install a separate Rust daemon as a root systemd service, with a small typed API over a local Unix socket. Authenticate each connection using kernel peer credentials and authorize operations against root-owned configuration.

**Tech Stack:** Rust, Tokio, Serde, Unix sockets, systemd, Tauri 2, React/TypeScript, native Linux packages.

---

## Recommendation and scope

Implement a privileged helper named `linux-security-hubd`. It owns firewall changes, managed DNS blocking, system VPN configuration, selected service changes, and protected monitoring reads. Keep UI rendering, preferences, and ordinary user-accessible reads in the desktop process.

```text
React UI → Tauri commands → authenticated Unix socket → root Rust daemon
                                                       ├── firewall
                                                       ├── managed hosts entries
                                                       ├── VPN
                                                       └── selected system services
```

Start with Debian/Ubuntu systems using systemd and a `.deb` package; add RPM support after the lifecycle tests pass. An AppImage alone cannot provision this system integration without an administrator-assisted setup step.

The one-time approval grants ongoing access to specific system operations. It does not make the desktop executable root. Any process running under an authorized user's UID can call the same API, so each operation must be safe within that grant. Never provide arbitrary command execution, unrestricted file writes, arbitrary package installation, or user-supplied systemd unit contents.

Installation and access enrollment must be explicit. Generic package installation often runs as root without reliably identifying the intended desktop user. Use a documented administrator installer wrapper that accepts and validates the intended local account, installs the package and enrolls its UID in the same elevated session. A plain package installation must default to no enrolled users and explain the separate enrollment step. Do not infer authorization from `USER`, `LOGNAME`, a frontend-supplied username, or whichever session happens to be active.

Future package upgrades or changes to the enrolled user list may still require administrator approval. The promise covers normal application launches and already-authorized operations.

## Current code findings

| Area | Existing location | Required change |
| --- | --- | --- |
| Firewall | `src-tauri/src/network.rs`, `dashboard.rs` | Route protected status and mutations through daemon; verify command exit status |
| DNS blocking | `src-tauri/src/network.rs` | Replace direct writes, `pkexec`, and ownership changes with managed daemon updates |
| VPN / kill switch | `src-tauri/src/vpn.rs` | Move system configuration, privileged commands and system autoconnect into daemon |
| Service startup | `src-tauri/src/services.rs` | Authorize narrowly scoped service changes |
| Dependencies | `src-tauri/src/onboarding.rs` | Resolve required dependencies during package installation |
| Protected monitoring | `connection_monitor.rs`, `users.rs`, `network.rs` | Audit permissions; move only necessary protected reads |
| Packaging | `src-tauri/tauri.conf.json` | Add helper, units, installation/removal scripts and dependency declarations |

Two existing defects should be addressed first:

- `has_dns_write_access()` calls `fs::write(HOSTS_PATH, "")`, which can truncate `/etc/hosts` when writable. A capability check must never write to the target.
- `toggle_firewall()` treats every successfully spawned process as a successful change, even when `ufw` exits with an error.

`run_dns_privilege_setup()` also changes `/etc/hosts` ownership to a desktop user. Remove this behavior. Existing installations need an explicit repair path that preserves file content and restores appropriate root ownership; lost content cannot be reconstructed without a backup.

## Task 1: Correct destructive checks and false success

**Modify:** `src-tauri/src/network.rs`.

- [ ] Add a regression test using a temporary hosts fixture: checking capability leaves its bytes unchanged.
- [ ] Replace the write-based capability probe with a non-mutating check; ultimately use daemon availability and authorization status.
- [ ] Add a command-runner seam and regression test where a nonzero UFW exit produces an error and no success state.
- [ ] Check exit status, preserve useful bounded error output, and read back firewall state after success.
- [ ] Remove the ownership-changing setup path when Task 5 supplies the replacement; until then report that administrator setup is required without modifying ownership.

**Acceptance:** Tests never touch real `/etc/hosts` or firewall settings. Failed operations cannot appear successful.

## Task 2: Define a small shared protocol

**Create:** `crates/security-hub-protocol/Cargo.toml`, `crates/security-hub-protocol/src/lib.rs`.

**Modify:** `src-tauri/Cargo.toml` to add a path dependency.

- [ ] Define versioned request/response types and stable errors: `Unauthorized`, `Unavailable`, `VersionMismatch`, `InvalidInput`, `ToolUnavailable`, `OperationFailed`, `Timeout`.
- [ ] Start with `Health`, `GetCapabilities`, `GetFirewallStatus`, and `SetFirewallEnabled { enabled: bool }`.
- [ ] Add typed DNS, VPN, monitoring and service requests only as their implementations land.
- [ ] Specify length-prefixed JSON frames, a 64 KiB maximum frame, bounded response sizes, timeouts, and bounded concurrent requests.
- [ ] Test round trips, unknown operations, unsupported versions, malformed/truncated JSON and oversized frames.

**Acceptance:** The protocol contains no generic shell, executable, filesystem-path or package-install request.

## Task 3: Build the daemon and caller authorization

**Create:** `crates/security-hub-daemon/Cargo.toml`, `src/main.rs`, `src/server.rs`, `src/auth.rs`, `src/runner.rs` beneath that crate; `tests/authorization.rs`.

- [ ] Build the daemon independently of Tauri/WebKit and refuse production startup without the required privileges.
- [ ] Listen at `/run/linux-security-hub/control.sock`; use a root-owned runtime directory and explicitly set socket permissions.
- [ ] Read kernel-provided peer UID using Linux peer credentials, then authorize against `/etc/linux-security-hub/access.json` owned by root and not writable by other users.
- [ ] A broadly connectable local socket is acceptable only with authorization before every sensitive response or operation; reject unauthorized callers promptly and limit resources. Never trust a UID from request JSON.
- [ ] Recheck policy on every request so revocation applies to established connections. Fail closed on missing or invalid policy.
- [ ] Add a root-only enrollment command that validates a local account, records its UID, and updates policy atomically. Document removal/re-enrollment when an account is deleted or a UID reused.
- [ ] Execute fixed absolute executable paths with discrete arguments, a controlled environment, timeout, output limit, and child-process cleanup. Validate tool paths for each supported distribution.
- [ ] Record caller UID, operation, result and duration in the journal. Redact keys, credentials and sensitive configuration.
- [ ] Test unauthorized/authorized peers, policy changes, malformed requests, resource limits and child failure/timeout behavior.

**Acceptance:** Supplying a different username or UID in a request never changes caller identity. Unenrolled users receive no privileged data or effects.

## Task 4: Introduce the Tauri client and migrate firewall operations

**Create:** `src-tauri/src/privileged_client.rs`, daemon `src/operations/mod.rs`, `src/operations/firewall.rs`.

**Modify:** `src-tauri/src/lib.rs`, `network.rs`, `dashboard.rs`.

- [ ] Add async connection, protocol negotiation and structured error mapping; never block the UI while waiting.
- [ ] Route firewall status and toggles through the daemon while preserving existing frontend command signatures where practical.
- [ ] Use noninteractive UFW invocation with validated fixed arguments; check exit status and return observed state.
- [ ] Test denied access, missing service, missing UFW, command failure and successful state changes with mocks.
- [ ] On disconnect after a mutation, refresh actual state rather than blindly replaying the operation.

**Acceptance:** The desktop runs without root; firewall failure is visible and cannot produce a false enabled indicator.

## Task 5: Migrate DNS blocking safely

**Create:** daemon `src/operations/hosts.rs` and `tests/hosts.rs`.

**Modify:** `src-tauri/src/network.rs`, `src/components/network/DnsPanel.tsx`.

- [ ] Accept validated domain entries, not replacement `/etc/hosts` content or an arbitrary destination path.
- [ ] Keep existing unmanaged entries byte-preserved where feasible; update only an explicitly delimited application-managed block.
- [ ] Serialize application writes, detect external changes, reject unexpected symlinks/file types and fail safely on unsupported mount layouts.
- [ ] Use a securely created temporary file in the same directory, preserve required metadata, flush and atomically replace; retain a root-readable backup for recovery.
- [ ] Remove direct desktop writes, temporary-file `pkexec cp`, write probes and ownership-changing setup.
- [ ] Update user database state only after success, or explicitly retain pending/failed state for reconciliation.
- [ ] Test newline injection, malformed domains, concurrent edits, failed writes, preservation of unrelated entries and repair of legacy ownership without content loss.

**Acceptance:** `/etc/hosts` remains root-owned, and DNS authorization checks never modify it.

## Task 6: Migrate VPN and selected service operations

**Create:** daemon `src/operations/vpn.rs`, `src/operations/services.rs`, with corresponding integration tests.

**Modify:** `src-tauri/src/vpn.rs`, `src-tauri/src/services.rs`.

- [ ] Validate interface names, addresses, keys, ports and connection identifiers; reject paths, options and embedded newlines.
- [ ] Generate WireGuard configuration server-side under a fixed managed directory with root-only private-key access. Never execute imported `PreUp`, `PostUp`, `PreDown` or `PostDown` hooks.
- [ ] Resolve approved NetworkManager connections by stable identifier; define whether each is system-owned or user-owned.
- [ ] Implement autoconnect through fixed service templates or supported NetworkManager settings, never user-supplied unit files.
- [ ] Replace kill-switch-wide `ufw reset` behavior with application-owned rules; preserve unrelated firewall policy, serialize changes and handle partial failures.
- [ ] Authorize service startup changes against a root-owned allowlist. Validate names and reject arbitrary paths, templates and option-like input unless explicitly supported.
- [ ] Test failed VPN start, invalid config, key redaction, unrelated-rule preservation and disallowed service changes.

**Acceptance:** VPN configuration cannot become a root shell script; service control cannot enable arbitrary user-written units.

## Task 7: Audit remaining privileged reads and dependency setup

**Modify:** `src-tauri/src/connection_monitor.rs`, `users.rs`, `dashboard.rs`, `network.rs`, `onboarding.rs`.

- [ ] Classify every command/file access as ordinary read, protected read or mutation; record its final owner in this document.
- [ ] Add scoped daemon endpoints for required journal/socket/process visibility; bound time ranges, output and permitted targets.
- [ ] Keep ordinary file scans and user-data reads unprivileged. Do not add unrestricted root file reading to solve permission failures.
- [ ] Install required utilities through package dependencies during initial installation. Replace arbitrary `install_dependencies(packages)` with status and administrator installation guidance.
- [ ] Clearly identify optional features whose later dependency installation requires another administrator action; include them initially if they are part of the promised prompt-free feature set.

**Acceptance:** Supported everyday operations do not invoke `sudo` or `pkexec`; unavailable data is identified rather than silently presented as complete.

## Task 8: Package the service and installation lifecycle

**Create:** `packaging/systemd/linux-security-hub.service`, `packaging/debian/postinst`, `prerm`, `postrm`, `packaging/install.sh`, `scripts/build-helper.sh`.

**Modify:** `src-tauri/tauri.conf.json`, `package.json`.

- [ ] Build the helper for the same target architecture as the GUI and include it as `/usr/libexec/linux-security-hubd` with root ownership and no group/world write permission.
- [ ] Package the system unit, dependency declarations and empty/default-deny authorization policy; preserve administrator policy on upgrades.
- [ ] Configure a system service with `User=root`, `Type=exec`, fixed `ExecStart`, `Restart=on-failure`, `RuntimeDirectory=linux-security-hub` and `UMask=0077`; explicitly set the IPC socket mode separately.
- [ ] Evaluate `NoNewPrivileges`, filesystem restrictions and capabilities against actual UFW/WireGuard/systemd needs. Enable only verified hardening; document required writable locations and capabilities.
- [ ] Make lifecycle scripts idempotent: reload units, start on install, restart on upgrade, stop on removal, and respect package-manager service-start policy and offline installs.
- [ ] Implement the administrator wrapper for account selection, installation and enrollment in one elevated session. Treat partial installation/enrollment failure explicitly.
- [ ] Define removal versus purge: stop the service and revoke its endpoint; preserve data on removal, remove policy/secrets only on explicit purge. Document managed DNS/firewall/VPN cleanup without resetting unrelated configuration.
- [ ] Add equivalent RPM scripts and distribution dependencies only after Debian tests pass.

**Acceptance:** Fresh install, reinstall, upgrade, reboot, removal and purge work in disposable VMs. A generic package install never guesses which account to trust.

## Task 9: Show backend readiness in the interface

**Modify:** `src/hooks/useBackend.ts`, `src/types/index.ts`, `src/pages/Onboarding.tsx`, `src/components/StatusBar.tsx`, `src/components/ErrorBanner.tsx`, `src-tauri/capabilities/default.json`.

- [ ] Distinguish ready, service unavailable, unauthorized account, incompatible version and missing optional tools.
- [ ] Disable unavailable privileged actions while keeping ordinary views usable.
- [ ] Explain persistent access during installation and provide specific recovery instructions without asking for passwords in the app.
- [ ] Remove obsolete permission setup controls and unnecessary shell-plugin access after migration.
- [ ] Test readiness transitions and ensure denied/failed actions never show success.

**Acceptance:** Launching the app causes no elevation prompt; actionable errors replace silent failures.

## Task 10: Verify and document the complete workflow

**Create:** `docs/privileged-service.md`, `scripts/test-package-vm.md`.

**Modify:** `README.md`.

Run relevant checks as each task lands, then run the complete set:

```sh
rtk cargo test --manifest-path crates/security-hub-protocol/Cargo.toml
rtk cargo test --manifest-path crates/security-hub-daemon/Cargo.toml
rtk cargo test --manifest-path src-tauri/Cargo.toml
rtk npm test
rtk npm run build
rtk npm run tauri -- build --bundles deb
rtk proxy systemd-analyze verify packaging/systemd/linux-security-hub.service
```

Expected: tests and builds exit successfully; unit verification has no unresolved unit configuration errors. New crate commands become valid after their tasks are implemented. Verify the packaged payload includes the helper and executable maintainer scripts.

Use disposable systemd VMs for real integration tests; never change the developer workstation's firewall, VPN or hosts file as part of automated tests.

- [ ] Install through the intended administrator flow; verify daemon UID is 0 and GUI UID is the desktop user's UID.
- [ ] Exercise firewall, DNS, VPN and allowed service changes with no further authentication dialogs.
- [ ] Verify an unenrolled second user cannot read protected data or perform mutations.
- [ ] Attempt forged identity, malformed requests, argument/path injection and WireGuard hook injection; all must fail without effects.
- [ ] Revoke access while a connection is open and verify the next request is denied.
- [ ] Restart the daemon, reboot, and upgrade mismatched protocol versions; verify safe recovery and clear UI errors.
- [ ] Verify unrelated hosts entries and firewall rules survive all operations and cleanup.
- [ ] Verify secrets never appear in logs, responses intended for ordinary status, or world-readable files.
- [ ] Document enrollment, revocation, supported distributions, startup failure, uninstall behavior, and the trust granted to an authorized UID.

## Delivery order and completion criteria

Implement Tasks 1–4 first for a working, authenticated firewall slice. Complete DNS, VPN, remaining reads and packaging next; finish UI and VM lifecycle verification before release. Keep implementation commits scoped to individual tasks; do not install or activate the service on the development host merely to write or unit-test it.

The feature is complete when installation plus explicit user enrollment is the only elevation needed for the supported feature set, the GUI remains unprivileged, unauthorized callers are denied, real command failures surface correctly, and install/upgrade/removal pass in a fresh VM.

## References

- [Tauri Linux package configuration](https://v2.tauri.app/reference/config/)
- [Tauri Debian packaging](https://v2.tauri.app/distribute/debian/)
- [systemd service units](https://www.freedesktop.org/software/systemd/man/256/systemd.service.html)

This document is a proposed implementation plan. No daemon, policy, system service or privilege grant has been installed by creating it.
