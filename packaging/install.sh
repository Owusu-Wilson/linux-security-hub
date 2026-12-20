#!/bin/sh
# Install Linux Security Hub and explicitly enroll one local desktop account in
# the same elevated session. Run with sudo; the app never elevates itself.
set -eu

usage() {
    cat <<'EOF'
Usage: sudo packaging/install.sh --user NAME [--no-start] PACKAGE.deb

  --user NAME   Local, non-root account to authorize for privileged operations.
  --no-start    Do not restart the helper after enrollment. The package's own
                service handling still runs during installation.
  --help        Show this message.

The account must already exist locally and have a usable login shell. The
package may also be installed directly (for example with apt); that defaults to
deny-all access and requires a separate enrollment step.
EOF
}

die() {
    echo "install.sh: $*" >&2
    exit 1
}

[ "$(id -u)" -eq 0 ] || die "run this installer with sudo or as root"

USER_NAME=
DEB=
START=1

while [ "$#" -gt 0 ]; do
    case "$1" in
        --user)
            [ "$#" -ge 2 ] || die "--user requires an account name"
            USER_NAME=$2
            shift 2
            ;;
        --no-start)
            START=0
            shift
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        -*)
            die "unknown option: $1"
            ;;
        *)
            [ -z "$DEB" ] || die "only one package path may be given"
            DEB=$1
            shift
            ;;
    esac
done

[ -n "$USER_NAME" ] || die "--user NAME is required; this installer never guesses an account"
[ -n "$DEB" ] || die "a .deb package path is required"
[ -f "$DEB" ] || die "package not found: $DEB"
DEB=$(realpath "$DEB")

case "$USER_NAME" in
    ''|[-.]*)
        die "invalid account name: $USER_NAME"
        ;;
esac
case "$USER_NAME" in
    *[!A-Za-z0-9_.\$-]*)
        die "invalid account name: $USER_NAME"
        ;;
esac
[ "${#USER_NAME}" -le 32 ] || die "account name must be 1-32 characters"

PASSWD=$(getent passwd "$USER_NAME" || true)
[ -n "$PASSWD" ] || die "no local account named $USER_NAME"

UID_FIELD=$(printf '%s\n' "$PASSWD" | cut -d: -f3)
SHELL_FIELD=$(printf '%s\n' "$PASSWD" | cut -d: -f7)
[ "$UID_FIELD" -ne 0 ] || die "refusing to enroll the root account"
case "$SHELL_FIELD" in
    */nologin|*/false|'')
        die "$USER_NAME has no usable login shell ($SHELL_FIELD)"
        ;;
esac

if dpkg -s linux-security-hub >/dev/null 2>&1; then
    echo "install.sh: upgrading the existing package" >&2
fi

echo "install.sh: installing $DEB with dependencies" >&2
# --reinstall makes this idempotent: a dev build with the same version number
# as the installed package would otherwise be skipped as "already newest".
apt-get install --reinstall -y "$DEB"

echo "install.sh: enrolling $USER_NAME (uid $UID_FIELD)" >&2
if ! /usr/sbin/linux-security-hubd --enroll-user "$USER_NAME"; then
    echo "install.sh: installation succeeded but enrollment failed." >&2
    echo "install.sh: run 'sudo linux-security-hubd --enroll-user $USER_NAME' to retry." >&2
    exit 1
fi

if [ "$START" -eq 1 ] && [ -d /run/systemd/system ]; then
    if command -v deb-systemd-invoke >/dev/null 2>&1; then
        deb-systemd-invoke restart linux-security-hub.service >/dev/null 2>&1 || {
            echo "install.sh: the helper did not restart; check 'systemctl status linux-security-hub.service'" >&2
            exit 1
        }
    else
        systemctl restart linux-security-hub.service || {
            echo "install.sh: the helper did not restart; check 'systemctl status linux-security-hub.service'" >&2
            exit 1
        }
    fi
fi

echo "install.sh: done. Launch Linux Security Hub as $USER_NAME; no elevation prompt is expected." >&2
echo "install.sh: this grant persists until 'sudo linux-security-hubd --revoke-user $USER_NAME'." >&2
