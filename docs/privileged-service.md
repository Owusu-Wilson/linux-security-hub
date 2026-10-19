# Privileged service

Linux Security Hub runs its desktop process as the logged-in user. A separate
system daemon, `linux-security-hubd`, owns the operations that need root:

```text
React UI -> Tauri commands -> authenticated Unix socket -> linux-security-hubd
                                                           |-- UFW firewall
                                                           |-- managed /etc/hosts block
                                                           |-- NetworkManager / WireGuard
                                                           `-- allowlisted systemd units
```

The desktop executable is never setuid and never runs `sudo` or `pkexec`. The
only elevation happens when an administrator installs the package and enrolls
an account.

## Trust model

- The daemon runs as `root` from a fixed systemd unit.
- The socket lives at `/run/linux-security-hub/control.sock`. It is world
  connectable (mode `0666`) so ordinary accounts can reach it, but every
  request is authorized.
- Caller identity comes only from kernel `SO_PEERCRED` peer credentials. A UID
  or username in request JSON is ignored.
- `/etc/linux-security-hub/access.json` is re-read for every request, so
  revocation also applies to connections that are already open.
- Missing, malformed, non-root-owned or group/world-writable policy fails
  closed: no privileged data and no effects.
- Frames are length-prefixed JSON, capped at 64 KiB, with bounded response
  sizes, timeouts, connection counts and request counts per connection.
- The protocol has no generic shell, executable, package-install or arbitrary
  path operation.

An authorized UID is trusted for the whole supported operation set. Any
process running as that UID can call the same API, so enroll only accounts you
would trust with firewall, DNS, VPN and allowlisted service changes.

## Supported distributions

Debian and Ubuntu systems using systemd are supported for the first release.
RPM packaging is intentionally deferred until the Debian lifecycle tests pass
in a disposable VM.

## Install

### Administrator wrapper (recommended)

```sh
sudo packaging/install.sh --user alice ./linux-security-hub_0.1.0_amd64.deb
```

The wrapper:

1. refuses to run without root;
2. requires an explicit `--user`, which must be an existing local, non-root
   account with a usable login shell;
3. installs the package with `apt-get`, resolving dependencies;
4. enrolls that account in the same elevated session; and
5. restarts the helper and reports partial failure explicitly.

It never guesses an account from `SUDO_USER`, `USER`, `LOGNAME` or the active
session.

### Plain package install

```sh
sudo apt install ./linux-security-hub_0.1.0_amd64.deb
```

A plain install configures **deny-all** access. No account is enrolled and the
daemon returns `unauthorized` to every caller until an administrator enrolls
one:

```sh
sudo linux-security-hubd --enroll-user alice
sudo linux-security-hubd --list-users
```

Enrollment rejects UID 0 and accounts without a usable login shell.
`--list-users` prints the enrolled username and UID recorded in the policy.

## Revocation and account changes

```sh
sudo linux-security-hubd --revoke-user alice
```

A username or numeric UID may be supplied. The next request on an existing
connection is denied. If an account is deleted, revoke it before the UID can be
reused; otherwise a new account that receives the same UID inherits the grant.
After a UID change, revoke the old entry and enroll the account again.

## What the daemon owns

| Area | Behavior |
| --- | --- |
| Firewall | Noninteractive `ufw`; exit status is checked and state is read back. |
| DNS blocking | Rewrites only the delimited managed block in `/etc/hosts`; unrelated bytes are preserved. |
| VPN | Validated NetworkManager profiles; autoconnect through NetworkManager settings, not user units. |
| WireGuard | Server-generated config under `/etc/wireguard`; imported hooks are rejected. |
| Kill switch | Application-owned `LSH_KILLSWITCH` chain in `OUTPUT`; unrelated rules are preserved. |
| Services | Startup changes only for units listed in `/etc/linux-security-hub/services.allow`. |
| Protected reads | Active connections, open ports and SSH auth-failure windows. |

### DNS file handling

Before each change the daemon:

- refuses symlinks and non-regular files;
- writes a root-readable backup to `/var/lib/linux-security-hub/hosts.backup`;
- creates a temporary file in the same directory, flushes it, sets safe mode,
  restores root ownership and atomically renames it over `/etc/hosts`; and
- writes `/var/lib/linux-security-hub/hosts-state.json` with the last hash and
  revision.

External edits are detected and preserved. `check_dns_privileges` is a
non-mutating daemon status query; it never writes to `/etc/hosts`.

### Service allowlist

The packaged allowlist is comment-only, which denies every startup change. Add
explicit unit names, one per line, for example:

```text
ssh.service
cups.service
```

Paths, globs and option-like input are rejected. Instantiated units such as
`user@1000.service` may be listed explicitly by instance name. Keep the file
root-owned and not writable by group or others.

## Interface states

The app polls `get_backend_readiness` and shows a banner with one of these
states:

| State | Meaning | Effect in the UI |
| --- | --- | --- |
| `ready` | Socket, policy and tools are available. | Privileged controls enabled. |
| `degraded` | Authorized, but optional tools are missing. | Banner lists missing tools; affected actions report `tool_unavailable`. |
| `service_unavailable` | Socket missing, daemon stopped or protocol timeout. | Privileged controls disabled; ordinary views remain usable. |
| `unauthorized` | Caller UID is not enrolled. | Privileged controls disabled. |
| `version_mismatch` | GUI and daemon protocol versions differ. | Privileged controls disabled. |

Launching the app never asks for a password. A denied or failed action leaves
the last known state unchanged and shows an error; it is never rendered as a
successful change.

## Upgrade, removal and purge

- **Upgrade:** existing `access.json` and `services.allow` are preserved. The
  helper restarts through `deb-systemd-invoke`, respecting package-manager
  service policy.
- **Remove:** the service is stopped and disabled, the socket disappears with
  its runtime directory, and policy/state under `/etc/linux-security-hub` and
  `/var/lib/linux-security-hub` are preserved.
- **Purge:** removes `access.json`, `services.allow`, the policy directory when
  empty, and `/var/lib/linux-security-hub` (including the hosts backup).

Purge does **not** silently rewrite system state that may belong to the
administrator. Clean up deliberately:

```sh
# Managed hosts block (only if you no longer want the blocked entries)
# On remove (not purge) the pre-change backup remains. Review it first: it
# reflects the file before the most recent apply, so re-apply later edits.
sudo cp /var/lib/linux-security-hub/hosts.backup /etc/hosts
# or edit /etc/hosts and remove the lines between the two
# "linux-security-hub managed block" markers.

# Kill switch, if it was left enabled
sudo iptables -D OUTPUT -j LSH_KILLSWITCH 2>/dev/null || true
sudo iptables -F LSH_KILLSWITCH 2>/dev/null || true
sudo iptables -X LSH_KILLSWITCH 2>/dev/null || true

# WireGuard interface and app-created config
sudo wg-quick down wg0 2>/dev/null || true
sudo rm -f /etc/wireguard/wg0.conf   # only if the app created it

# NetworkManager autoconnect can be changed in the app or with nmcli
sudo nmcli connection modify "<profile>" connection.autoconnect no
```

Unrelated firewall rules, hosts entries and WireGuard configuration are never
reset by package scripts.

## Troubleshooting

Check the service and its policy:

```sh
systemctl status linux-security-hub.service
journalctl -u linux-security-hub.service -n 50 --no-pager
sudo linux-security-hubd --list-users
ls -l /run/linux-security-hub/control.sock /etc/linux-security-hub/access.json
```

Common causes:

- **Service unavailable:** the unit is stopped, masked or failed. Start it with
  `sudo systemctl start linux-security-hub.service`.
- **Unauthorized:** the account is not enrolled, or its UID changed. Revoke the
  old entry and enroll again.
- **Version mismatch:** upgrade the desktop package and the helper together.
- **Denied service startup:** the unit is not in `services.allow`.
- **DNS status unavailable:** the daemon cannot inspect `/etc/hosts`, often
  because it is a symlink or an unsupported mount layout.

Do not change `/etc/hosts` ownership to the desktop user. The daemon performs
all writes as root and repairs legacy ownership itself.

## Development and tests

Build and test the helper without installing it:

```sh
cargo test --manifest-path crates/security-hub-protocol/Cargo.toml
cargo test --manifest-path crates/security-hub-daemon/Cargo.toml
cargo test --manifest-path src-tauri/Cargo.toml
npm test
```

Integration tests use temporary directories and never touch the real
`/etc/hosts`, firewall or VPN settings. To build a Debian package:

```sh
npm run tauri -- build --bundles deb
```

The package contains the helper at `/usr/libexec/linux-security-hubd`, the unit
at `/lib/systemd/system/linux-security-hub.service`, and default-deny policy
templates under `/usr/share/linux-security-hub/defaults`. Real lifecycle
verification belongs in a disposable VM; see `scripts/test-package-vm.md`.
