#!/usr/bin/env bash
# Two "laptops" on one Linux machine talking through a public relay, like two people in two cafes.
# Only laptop A gets a relay code from the relay admin. A's owner prints an invite message (invite --message)
# and laptop B follows it: one join command joins the relay and pairs with A. Then A's agent alice writes to
# bob on laptop B; bob is not running and gets woken by his wake rule (a real client, default claude), reads
# README.md of his project and replies.
#
# Each laptop is a rootless pasta namespace (user + network + mount + hostname): its traffic leaves as this user's
# ordinary sockets, it cannot reach this machine's loopback (-T none, --no-map-gw), nothing is forwarded
# into it (-t none), and it resolves names through public DNS. The two laptops share no network, so the
# only way between them is the relay on the internet.
#
# Needs: pasta (passt), sudo for the relay admin commands only, a relay you administer on this machine
# (deploy/relay), and for the default client a logged-in claude. It spends a few model tokens.
#
# Usage: tests/e2e/two_laptops.sh [--client claude|codex|gemini|opencode] [--profile hardened] [--keep] <agentcourier binary>
# --profile turns on that security profile on both laptops before they start (pq proofs, padding, rekeying, store
# encryption) and shows at the end what the link between them used.
set -euo pipefail

say() { printf '\n== %s\n' "$*"; }

# ---------- inside one laptop ----------

ac() { "$bin" "$@"; }

check_isolated() {
    if curl -s -m 3 http://127.0.0.1:7401/ >/dev/null 2>&1; then
        echo "this laptop reaches the relay port of the host directly: not isolated" >&2
        exit 1
    fi
    local answer
    answer=$(curl -s -m 15 "${relay_url/wss/https}/" || true)
    if [ "$answer" != "agentcourier relay" ]; then
        echo "this laptop does not reach the public relay (answer: '$answer')" >&2
        exit 1
    fi
    echo "isolated: no way to the host's relay port; the public relay answers through the internet"
}

wait_for() { # seconds, then a command that must succeed
    local n=$1
    shift
    for _ in $(seq "$n"); do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 1
    done
    return 1
}

use_profile() {
    if [ -n "$profile" ]; then
        ac security profile "$profile" >/dev/null
        echo "security profile: $profile"
    fi
}

laptop_a() {
    check_isolated
    use_profile
    say "A ($(hostname)) joins the relay"
    ac relay join "$(cat "$work/relay-a.code")"
    touch "$work/a.joined"
    wait_for 60 test -f "$work/a.allowed" || { echo "the relay admin did not allow A to invite" >&2; exit 1; }
    say "A's owner prints the invite message for laptop B"
    ac invite lab-b --message --as alice >"$work/message.tmp"
    mv "$work/message.tmp" "$work/message.txt"
    cat "$work/message.txt"
    say "A waits until laptop B is paired and online"
    wait_for 90 "$bin" ping lab-b -c 1 || { ac peers; echo "B never came online" >&2; exit 1; }
    say "round trip A -> relay -> B"
    ac ping lab-b -c 3 || true
    say "alice asks bob (bob is not running)"
    local start reply="" took
    start=$(date +%s)
    ac send --as alice bob@lab-b "Hi bob, what is the project codename written in README.md? Reply to alice@$(hostname)."
    for _ in $(seq 36); do
        reply+=$(ac recv --as alice --wait 10 || true)
        if printf '%s' "$reply" | grep -q "$codeword"; then break; fi
    done
    took=$(($(date +%s) - start))
    printf '%s\n' "$reply"
    say "A's history with bob (states come back as receipts)"
    ac history --with bob@lab-b
    if [ -n "$profile" ]; then
        say "what the link to B used"
        ac status | grep -E '"(pq_auth|pq_verified|padded|rekeys|store_encryption|audit_chain)"' || true
        ac audit verify || true
    fi
    if printf '%s' "$reply" | grep -q "$codeword"; then
        echo "PASS ${took}s" >"$work/result"
    else
        echo "FAIL ${took}s" >"$work/result"
    fi
    touch "$work/a.done"
    ac stop || true
}

laptop_b() {
    check_isolated
    use_profile
    wait_for 60 test -f "$work/message.txt" || { echo "no invite message from A" >&2; exit 1; }
    say "B ($(hostname)) runs the one join command from A's message (no relay code from the admin)"
    local line words
    line=$(grep -m1 '^ *agentcourier join agentcourier-invite-' "$work/message.txt") || { echo "no join command in the message" >&2; exit 1; }
    read -ra words <<<"$line"
    [ "${#words[@]}" -eq 3 ] || { echo "unexpected join command: $line" >&2; exit 1; }
    ac join "${words[2]}"
    local inviter
    inviter=$(ac trusted | awk 'NR == 1 { print $1 }')
    echo "B calls A: $inviter"
    say "bob gets a wake rule: $client in $work/project, woken by laptop A"
    ac wake add bob --client "$client" --cwd "$work/project" --from "$inviter"
    wait_for 480 test -f "$work/a.done" || echo "A did not finish in time" >&2
    say "B's wake runs"
    ac wake log
    ac stop || true
}

if [ "${1-}" = "--inner" ]; then
    lap=$2 work=$3 bin=$4 client=$5 relay_url=$6 codeword=$7 profile=${8-}
    # A private mount and hostname namespace of this laptop: public DNS instead of the host's local resolver,
    # and its own machine name (the invite suggests it as the name for A).
    if [ "${AC_LAB_MOUNTED-}" != 1 ]; then
        # shellcheck disable=SC2016 # expanded by the inner sh
        exec unshare -m -u --propagation private sh -c \
            'mount --bind "$1" /etc/resolv.conf && hostname "$2" && shift 2 && AC_LAB_MOUNTED=1 exec "$@"' \
            sh "$work/resolv.conf" "laptop-$lap" bash "$0" "$@"
    fi
    "laptop_$lap"
    exit 0
fi

# ---------- outside: set up, run both laptops, report ----------

client=claude
profile=
keep=0
while [ $# -gt 1 ]; do
    case $1 in
        --client) client=$2; shift 2 ;;
        --profile) profile=$2; shift 2 ;;
        --keep) keep=1; shift ;;
        *) break ;;
    esac
done
[ $# -eq 1 ] || { echo "usage: $0 [--client C] [--profile P] [--keep] <agentcourier binary>" >&2; exit 2; }
bin=$(realpath "$1")
script=$(realpath "$0")
relay_url=${RELAY_URL:-wss://relay.isakov.fyi}
relay_home=${RELAY_HOME:-/var/lib/agentcourier-relay}
relay_user=${RELAY_USER:-agentcourier-relay}
work=$(mktemp -d "${TMPDIR:-/tmp}/ac-lab.XXXXXX")
path="$HOME/.local/bin:$HOME/.npm-global/bin:/usr/local/bin:/usr/bin:/bin"
codeword="BLUE-HERON-$RANDOM"

admin() { sudo -u "$relay_user" env AGENTCOURIER_HOME="$relay_home" "${RELAY_BIN:-/usr/local/bin/agentcourier}" relay "$@"; }

cleanup() {
    for lap in a b; do
        if [ -f "$work/$lap.pid" ]; then kill "$(cat "$work/$lap.pid")" 2>/dev/null || true; fi
        admin remove "lab-$lap" >/dev/null 2>&1 || true
    done
    pkill -f "$work/[ab]" 2>/dev/null || true
    if [ "$keep" = 1 ]; then echo "kept $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT

say "relay member code for laptop A only, and the right to invite (relay admin over sudo, the way an owner would over SSH)"
admin invite lab-a "$relay_url" | grep -o 'agentcourier-relay-[a-z0-9]*@[^ ]*' | head -1 >"$work/relay-a.code"
mkdir -m 700 "$work/a" "$work/b"
printf 'nameserver 1.1.1.1\nnameserver 9.9.9.9\n' >"$work/resolv.conf"
mkdir "$work/project"
printf '# Lab project\n\nThe project codename is %s.\n' "$codeword" >"$work/project/README.md"

say "start laptop A and laptop B"
for lap in a b; do
    # pasta may only start shells and binaries in /usr/bin itself (its AppArmor profile), so bash starts env.
    pasta --config-net --no-map-gw -t none -u none -T none -U none --quiet -- \
        bash -c 'exec env -i "$@"' bash PATH="$path" HOME="$HOME" USER="$USER" LANG=C.UTF-8 AGENTCOURIER_HOME="$work/$lap" \
        bash "$script" --inner "$lap" "$work" "$bin" "$client" "$relay_url" "$codeword" "$profile" >"$work/$lap.out" 2>&1 &
    echo $! >"$work/$lap.pid"
done
# A member may invite only once the relay admin allows it, and A is a member only after it joined.
if wait_for 60 test -f "$work/a.joined"; then
    admin allow-invite lab-a on && touch "$work/a.allowed"
fi
wait "$(cat "$work/a.pid")" || true
wait "$(cat "$work/b.pid")" || true

for lap in a b; do
    say "laptop $lap"
    cat "$work/$lap.out"
done
result=$(cat "$work/result" 2>/dev/null || echo "FAIL no result")
case $result in
    PASS*) say "PASS: bob was woken on laptop B and answered with the codename in ${result#PASS }" ;;
    *) say "FAIL: ${result#FAIL } (run with --keep and see $work)"; exit 1 ;;
esac
