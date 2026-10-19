# Linux Security Hub

A Tauri + React desktop security dashboard for Linux. The GUI runs as your
normal user; a separate root systemd helper performs firewall, managed DNS,
VPN, WireGuard and allowlisted service operations after an administrator
enrolls your account once.

## Development

Prerequisites: Rust, Node.js, and the Tauri Linux system dependencies.

```sh
npm install
npm run tauri dev
```

The desktop app alone cannot perform privileged operations. For development,
run the helper from a terminal as root against the temporary system paths only
if you understand the effects; the test suites do not require or touch the real
`/etc/hosts`, firewall or VPN configuration.

## Tests

```sh
cargo test --manifest-path crates/security-hub-protocol/Cargo.toml
cargo test --manifest-path crates/security-hub-daemon/Cargo.toml
cargo test --manifest-path src-tauri/Cargo.toml
npm test
npm run build
```

## Packaging (Debian)

```sh
npm run tauri -- build --bundles deb
```

This builds the GUI, builds and stages the privileged helper, and produces a
`.deb` containing:

- the GUI;
- `/usr/libexec/linux-security-hubd`;
- `/lib/systemd/system/linux-security-hub.service`;
- default-deny policy templates; and
- install/remove maintainer scripts.

Install through the explicit administrator wrapper:

```sh
sudo packaging/install.sh --user alice ./linux-security-hub_<version>_<arch>.deb
```

A plain `apt install` defaults to deny-all access; enroll an account separately
with `sudo linux-security-hubd --enroll-user alice`.

See [`docs/privileged-service.md`](docs/privileged-service.md) for the trust
model, enrollment/revocation, interface states, cleanup and troubleshooting,
and [`scripts/test-package-vm.md`](scripts/test-package-vm.md) for disposable-VM
lifecycle verification.

## Documentation

- [Privileged service](docs/privileged-service.md)
- [Implementation plan](docs/plans/2026-10-19-privileged-service.md)
- [VM package test checklist](scripts/test-package-vm.md)
