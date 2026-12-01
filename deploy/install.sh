#!/bin/sh
# Installs LFA on a Raspberry Pi (SPEC section 15), or upgrades it.
#
#   sudo deploy/install.sh [BINARY]
#
# BINARY defaults to bin/lfa-linux-arm64 next to this script's directory,
# then ./lfa. The script:
#   - creates the system user and group lfa (no login, no home);
#   - installs the binary as /usr/local/bin/lfa, the unit as
#     /etc/systemd/system/lfa.service, and lfa-capture@.service (which
#     brings a capture interface up with no IP configuration; enabling it
#     is the owner's step, docs/runbook.md section 2);
#   - creates /etc/lfa/config.yaml from the example and an empty
#     /etc/lfa/secrets.env (mode 0600), only if they do not exist yet;
#   - enables the service. An upgrade stops a running service first and
#     starts it again after; a fresh install is left stopped: edit the
#     config first.
# It never changes the network configuration: see docs/runbook.md for
# the capture interface. Run it again to upgrade; the config and secrets
# are kept.
#
# DESTDIR=/some/dir installs under that directory instead, without
# creating users, changing owners or calling systemctl (for packaging and
# tests).
set -eu

here=$(cd "$(dirname "$0")" && pwd)
dest=${DESTDIR:-}
bin=${1:-}
if [ -z "$bin" ]; then
	if [ -x "$here/../bin/lfa-linux-arm64" ]; then
		bin=$here/../bin/lfa-linux-arm64
	else
		bin=./lfa
	fi
fi

say() { printf '%s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

[ -f "$bin" ] && [ -x "$bin" ] || die "no executable LFA binary at $bin (build it with make build-arm64, or name it)"
[ -f "$here/lfa.service" ] && [ -f "$here/lfa-capture@.service" ] && [ -f "$here/config.example.yaml" ] ||
	die "lfa.service, lfa-capture@.service and config.example.yaml must sit next to this script"
if [ -z "$dest" ]; then
	[ "$(id -u)" -eq 0 ] || die "run it as root (sudo), or set DESTDIR"
	command -v systemctl >/dev/null || die "systemd is required"
fi
version=$("$bin" version 2>/dev/null) || die "$bin does not run on this machine (is it the arm64 build?)"
say "Installing $version"

# An upgrade stops the service first: it drains its queues and writes what
# it holds, and the new unit's watchdog never applies to an old binary.
was_active=no
if [ -z "$dest" ] && systemctl is-active --quiet lfa.service; then
	was_active=yes
	say "Stopping the running service for the upgrade"
	systemctl stop lfa.service
fi

# The user the service runs as.
if [ -z "$dest" ]; then
	if ! getent passwd lfa >/dev/null; then
		useradd --system --user-group --home-dir /var/lib/lfa --no-create-home --shell /usr/sbin/nologin lfa
		say "Created the system user lfa"
	fi
fi

# owner USER:GROUP FILE: chown unless staging into DESTDIR.
owner() { [ -n "$dest" ] || chown "$1" "$2"; }

install -d -m 0755 "$dest/etc/lfa" "$dest/usr/local/bin" "$dest/etc/systemd/system"
install -d -m 0750 "$dest/var/lib/lfa"
owner lfa:lfa "$dest/var/lib/lfa"

# The binary, replaced atomically: a running daemon keeps its old one
# until it restarts.
tmp="$dest/usr/local/bin/.lfa.new.$$"
install -m 0755 "$bin" "$tmp"
mv -f "$tmp" "$dest/usr/local/bin/lfa"

install -m 0644 "$here/lfa.service" "$dest/etc/systemd/system/lfa.service"
install -m 0644 "$here/lfa-capture@.service" "$dest/etc/systemd/system/lfa-capture@.service"

# The config and the secrets are the owner's: never overwritten.
if [ -e "$dest/etc/lfa/config.yaml" ]; then
	say "Kept /etc/lfa/config.yaml"
else
	install -m 0640 "$here/config.example.yaml" "$dest/etc/lfa/config.yaml"
	owner root:lfa "$dest/etc/lfa/config.yaml"
	say "Created /etc/lfa/config.yaml from the example"
fi
if [ -e "$dest/etc/lfa/secrets.env" ]; then
	say "Kept /etc/lfa/secrets.env"
else
	umask 077
	cat >"$dest/etc/lfa/secrets.env" <<'EOF'
# LFA secrets, loaded by systemd (EnvironmentFile). Mode 0600, owner lfa.
# Uncomment and fill in what you use; see /etc/lfa/config.yaml.
#ABUSECH_AUTH_KEY=
#ABUSEIPDB_KEY=
#NVD_API_KEY=
#ANTHROPIC_API_KEY=
#SMTP_PASSWORD=
EOF
	chmod 0600 "$dest/etc/lfa/secrets.env"
	owner lfa:lfa "$dest/etc/lfa/secrets.env"
	say "Created /etc/lfa/secrets.env (empty, mode 0600)"
fi

if [ -n "$dest" ]; then
	say "Staged into $dest; skipped the user, owners and systemctl"
	exit 0
fi

systemctl daemon-reload
systemctl enable lfa.service >/dev/null
if [ "$was_active" = yes ]; then
	systemctl start lfa.service
	say "Started the service again with the new binary"
	exit 0
fi

cat <<'EOF'

LFA is installed and enabled, but not started. Next:
  1. Prepare the capture interface (no IP configuration): docs/runbook.md,
     section 2, ending with: sudo systemctl enable --now lfa-capture@IFACE
  2. Edit /etc/lfa/config.yaml: capture.interface, dashboard.bind, and
     anything else you need. Put API keys in /etc/lfa/secrets.env.
  3. Set the dashboard password:  sudo -u lfa lfa admin set-password
  4. Start it:                    sudo systemctl start lfa
  5. Watch it:                    journalctl -u lfa -f
LFA does not capture until capture.interface names an interface.
EOF
