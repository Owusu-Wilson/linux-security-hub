# Debian package lifecycle test (disposable VM)

Run every step in a throwaway Debian 12 or Ubuntu 24.04 VM with systemd. Never
run these checks on the development workstation: they change firewall, VPN and
`/etc/hosts` state.

Record the VM image, architecture, package version and results. Destroy the VM
afterwards.

## 0. Prepare the VM

```sh
sudo apt update
sudo apt install -y ./linux-security-hub_<version>_<arch>.deb   # or the wrapper
id
getent passwd "$USER"
```

Create a second unprivileged account for the authorization test:

```sh
sudo useradd -m -s /bin/bash second
sudo passwd second
```

## 1. Fresh install with deny-all policy

Install the package directly (no wrapper):

```sh
sudo apt install -y ./linux-security-hub_<version>_<arch>.deb
```

Verify:

- [ ] `systemctl status linux-security-hub.service` is active and the process UID is `0`.
- [ ] `/run/linux-security-hub/control.sock` exists; the desktop user can connect.
- [ ] `/usr/libexec/linux-security-hubd` is `root:root` and not group/world writable.
- [ ] `/etc/linux-security-hub/access.json` is `root:root`, mode `0600`, and contains `"users": []`.
- [ ] `/etc/linux-security-hub/services.allow` is root-owned and denies every unit.
- [ ] Launching the GUI shows the **unauthorized** banner and no password prompt.
- [ ] Firewall, DNS, VPN and service controls are disabled without claiming success.

## 2. Explicit enrollment

```sh
sudo linux-security-hubd --enroll-user "$USER"
sudo linux-security-hubd --list-users
```

- [ ] The GUI becomes `ready` (or `degraded` and lists missing tools) within one poll cycle.
- [ ] The GUI UID is the desktop account's UID and the daemon UID is `0`.

Run the supported operations with no further authentication dialogs:

- [ ] Enable and disable UFW; read back the actual state.
- [ ] Add and remove a blocked domain; confirm only the managed block changed.
- [ ] Import a blocklist; unrelated `/etc/hosts` lines are byte-identical.
- [ ] Connect and disconnect an approved VPN profile.
- [ ] Toggle VPN autoconnect; confirm NetworkManager, not a user unit, changed.
- [ ] Create and bring up a WireGuard profile if `wireguard-tools` is installed.
- [ ] Enable the kill switch; unrelated `iptables` rules remain.
- [ ] Enable startup for an allowlisted unit and verify denial for another unit.

## 3. Second user is denied

Log in as `second` and launch the app, or call the socket with a small client:

- [ ] The UI reports **unauthorized**.
- [ ] No protected reads or mutations succeed.
- [ ] No firewall, DNS, VPN or service effect occurs.

## 4. Attack checks

- [ ] Send a forged username/UID in request JSON; identity still comes from `SO_PEERCRED`.
- [ ] Send malformed, truncated and oversized frames; the daemon rejects them and stays healthy.
- [ ] Try DNS domains containing newlines, comments or path components; all are rejected.
- [ ] Try WireGuard `PreUp`/`PostUp`/`PreDown`/`PostDown` hooks; they are rejected.
- [ ] Try `/usr/lib/systemd/system/evil.service`, `--now` and globs as service names; all are rejected.
- [ ] Try a symlinked `/etc/hosts`; the daemon refuses to modify it.

## 5. Revocation while connected

Keep the GUI open, then:

```sh
sudo linux-security-hubd --revoke-user "$USER"
```

- [ ] The next request on the existing connection is denied; a restart is not required.
- [ ] Re-enrollment restores access.
- [ ] Deleting an account and reusing its UID without revoking is documented as unsafe; test that `--revoke-user <uid>` removes the old grant.

## 6. Restart, reboot and version mismatch

- [ ] `sudo systemctl restart linux-security-hub.service`; the GUI recovers without elevation.
- [ ] Reboot; the service starts and the GUI is ready.
- [ ] Install a GUI with a different protocol version; the UI reports **version mismatch** and disables privileged controls.
- [ ] Restore matching versions; the UI recovers after restart.

## 7. Upgrade

Install a newer package over the old one:

- [ ] Existing `access.json` and `services.allow` are unchanged.
- [ ] The service restarts and the enrolled account keeps access.
- [ ] An administrator edit to the policy survives the upgrade.

## 8. Removal and purge

```sh
sudo apt remove linux-security-hub
```

- [ ] The service stops and is disabled; the socket is gone.
- [ ] `access.json`, `services.allow` and `/var/lib/linux-security-hub` still exist.
- [ ] Managed `/etc/hosts` entries and firewall rules are untouched.

```sh
sudo apt purge linux-security-hub
```

- [ ] Policy, allowlist, state directory and the hosts backup are removed.
- [ ] `/etc/linux-security-hub` is removed if empty.
- [ ] Unrelated hosts entries, firewall rules and WireGuard files remain.
- [ ] The documented cleanup steps remove only application-owned state.

## 9. Offline and service-policy behavior

- [ ] Install with `policy-rc.d` denying service starts; the package install still succeeds and explains how to start the helper.
- [ ] Install without network access using a local `.deb` and preinstalled dependencies; lifecycle scripts do not fail on missing tools.
- [ ] Missing optional tool (for example `nmcli`) produces `degraded`, not a false success.

## 10. Evidence

Attach:

- package name/version and VM image;
- `systemctl status` and relevant journal lines;
- `stat` output for the helper, policy and socket;
- before/after `/etc/hosts` diffs;
- results for every checkbox above.
