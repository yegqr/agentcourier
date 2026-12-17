#!/bin/sh
# Installs or updates the agentcourier relay as a hardened systemd service (see README.md in this folder).
# Usage: sudo deploy/relay/install.sh [--dry-run] <path to the agentcourier binary>
# Safe to run again: an existing key, user and state folder are kept; the binary and unit are replaced.
set -eu
umask 077

user=agentcourier-relay
state=/var/lib/agentcourier-relay
bin_dest=/usr/local/bin/agentcourier
unit_dest=/etc/systemd/system/agentcourier-relay.service
credstore=/etc/credstore.encrypted
cred_file=$credstore/agentcourier-relay.key
# Must match KEY_CREDENTIAL in src/config.rs and LoadCredentialEncrypted= in the unit.
cred_name=agentcourier-key
health=http://127.0.0.1:7401/

dry=0
if [ "${1-}" = "--dry-run" ]; then
    dry=1
    shift
fi
if [ $# -ne 1 ]; then
    echo "usage: sudo $0 [--dry-run] <path to the agentcourier binary>" >&2
    exit 2
fi
bin=$1
here=$(cd "$(dirname "$0")" && pwd)
if [ ! -x "$bin" ]; then
    echo "error: $bin is not an executable file" >&2
    exit 1
fi
if [ "$dry" = 0 ] && [ "$(id -u)" -ne 0 ]; then
    echo "error: run with sudo (or pass --dry-run to only print the steps)" >&2
    exit 1
fi

step() {
    printf '\n== %s\n' "$*"
}

# Prints a command, then runs it unless this is a dry run.
run() {
    printf '+ %s\n' "$*"
    if [ "$dry" = 0 ]; then
        "$@"
    fi
}

step "system user $user"
if getent passwd "$user" >/dev/null; then
    echo "exists"
else
    run useradd --system --user-group --home-dir "$state" --no-create-home --shell /usr/sbin/nologin "$user"
fi

step "state folder $state (only $user can enter it)"
run install -d -m 0700 -o "$user" -g "$user" "$state"

step "binary $bin_dest"
run install -m 0755 -o root -g root "$bin" "$bin_dest.new"
run mv -f "$bin_dest.new" "$bin_dest"

step "relay key as an encrypted credential $cred_file"
if [ -e "$cred_file" ]; then
    echo "exists, kept"
else
    run install -d -m 0700 -o root -g root "$credstore"
    # /run is in memory, so the plain key never reaches a disk.
    if [ "$dry" = 0 ]; then
        tmp=$(mktemp -d /run/agentcourier-relay-key.XXXXXX)
        trap 'shred -u "$tmp/key" 2>/dev/null || rm -f "$tmp/key"; rm -rf "$tmp"' EXIT
    else
        tmp=/run/agentcourier-relay-key.XXXXXX
        echo "+ mktemp -d /run/agentcourier-relay-key.XXXXXX"
    fi
    echo "+ $bin_dest keygen $tmp/key > $tmp/relay.pub"
    if [ "$dry" = 0 ]; then
        (umask 077 && "$bin_dest" keygen "$tmp/key" >"$tmp/relay.pub")
    fi
    run systemd-creds encrypt --name="$cred_name" "$tmp/key" "$cred_file"
    run chmod 0600 "$cred_file"
    if command -v shred >/dev/null; then
        run shred -u "$tmp/key"
    else
        run rm -f "$tmp/key"
    fi
    # The public key lets admin commands make invite codes without the private key.
    run install -m 0600 -o "$user" -g "$user" "$tmp/relay.pub" "$state/relay.pub"
    run rm -rf "$tmp"
fi

step "service unit $unit_dest"
run install -m 0644 -o root -g root "$here/agentcourier-relay.service" "$unit_dest"
run systemctl daemon-reload
run systemctl enable --now agentcourier-relay
# enable --now does not restart a running relay; a restart picks up a new binary or unit.
run systemctl restart agentcourier-relay

step "sandbox score (lower is safer; the full table: systemd-analyze security agentcourier-relay)"
echo "+ systemd-analyze security --no-pager agentcourier-relay | tail -n 1"
if [ "$dry" = 0 ]; then
    systemd-analyze security --no-pager agentcourier-relay | tail -n 1
fi

step "health check $health"
if [ "$dry" = 0 ]; then
    tries=0
    until curl -s "$health"; do
        tries=$((tries + 1))
        if [ "$tries" -ge 10 ]; then
            echo "no answer; see: journalctl -u agentcourier-relay -n 50" >&2
            exit 1
        fi
        sleep 1
    done
else
    echo "+ curl -s $health"
fi
echo
echo "Done. Invite a member: sudo -u $user env AGENTCOURIER_HOME=$state $bin_dest relay invite <name> wss://<your relay host>"
