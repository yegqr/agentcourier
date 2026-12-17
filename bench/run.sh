#!/usr/bin/env bash
# Measures agentcourier on this machine: agent-to-agent message latency, file throughput and the token cost of
# sharing a repository. Builds nothing; every node gets a home in a fresh temp folder and is stopped at the end.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
usage: bench/run.sh <agentcourier binary> [--messages N] [--file-mb N] [--no-scan-run] [--save]
                    [--repo DIR] [--read FILE,FILE,...] [--relay-code-a CODE --relay-code-b CODE]
  --messages N       messages per latency run (default 200)
  --file-mb N        size of the random files in MiB (default 50)
  --no-scan-run      skip the runs that need the receiver's malware scanner (random binary file, repository)
  --repo DIR         sample repository for the token numbers (default: the repository holding this script)
  --read FILES       files the receiving agent reads after the repository arrives (default for this
                     repository: README.md,src/node/delivery.rs)
  --relay-code-*     two relay member codes (agentcourier relay invite on the relay machine): also measure
                     latency between two nodes through that relay
  --save             also write the results to bench/results/<date>-<host>.md (otherwise they are only printed)
Temp homes go under $BENCH_TMP, default target/bench-tmp in this repository (a disk folder, not a RAM-backed /tmp).
EOF
  exit 2
}

[[ $# -ge 1 && $1 != -* ]] || usage
exe=$(realpath "$1")
shift
[[ -x $exe ]] || { echo "not an executable: $exe" >&2; exit 2; }
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
top=$(git -C "$here" rev-parse --show-toplevel)
repo=$top
messages=200 file_mb=50 scan_run=1 save=0 code_a="" code_b="" relay_args=0 reads="" label=""
while [[ $# -gt 0 ]]; do
  case $1 in
    --no-scan-run) scan_run=0; shift; continue ;;
    --save) save=1; shift; continue ;;
  esac
  # Every other option takes a value.
  [[ $# -ge 2 && -n $2 && $2 != --* ]] || usage
  case $1 in
    --messages) messages=$2 ;;
    --file-mb) file_mb=$2 ;;
    --repo) repo=$(realpath "$2") ;;
    --read) reads=$2 ;;
    --relay-code-a) code_a=$2; relay_args=1 ;;
    --relay-code-b) code_b=$2; relay_args=1 ;;
    *) usage ;;
  esac
  shift 2
done
# A relay run needs both codes; checked before any node starts or any result file is written.
if [[ $relay_args -gt 0 && ( -z $code_a || -z $code_b ) ]]; then
  echo "--relay-code-a and --relay-code-b go together: give both codes, or neither to skip the relay run" >&2
  exit 2
fi
if [[ -z $reads ]]; then
  if [[ $repo == "$top" ]]; then
    reads="README.md,src/node/delivery.rs"
    label="agentcourier (this repository)"
    question="how does a node limit a flood of incoming messages? (README.md plus src/node/delivery.rs answer it)"
  else
    reads="README.md"
    question="none given; the receiver reads README.md only"
  fi
else
  question="none given; the receiver reads ${reads//,/, }"
fi

unset AGENTCOURIER_NAME
mkdir -p "${BENCH_TMP:=$top/target/bench-tmp}"
work=$(mktemp -d "$BENCH_TMP/acbench.XXXXXX")
homes=()
pids=()
cleanup() {
  local h p
  for h in "${homes[@]}"; do (cd "$work" && AGENTCOURIER_HOME=$h "$exe" stop >/dev/null 2>&1) || true; done
  for p in "${pids[@]}"; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  rm -rf "$work"
}
trap cleanup EXIT

# Homes are relative to the work folder (short socket paths), so every command runs from there.
ac() { (cd "$work" && AGENTCOURIER_HOME=$1 "$exe" "${@:2}"); }
bench() { (cd "$work" && python3 -I "$here/bench.py" "$@"); }
say() { echo "== $*" >&2; }

# record KIND HELPER-ARGS...: runs one measurement and keeps its JSON line, tagged with KIND.
record() {
  local kind=$1 out
  shift
  out=$(bench "$@")
  printf '{"kind": "%s", %s\n' "$kind" "${out#\{}" >>"$work/results.jsonl"
  echo "$kind: $out" >&2
}

# start_node HOME: a node with its own ports; the flood limit is raised and the malware scanner is off (see report).
start_node() {
  local h=$1 port ipc pid i
  read -r port ipc < <(python3 -I -c 'import socket
s = [socket.socket() for _ in range(2)]
for x in s: x.bind(("127.0.0.1", 0))
print(*[x.getsockname()[1] for x in s])')
  mkdir -p "$work/$h"
  printf 'listen = "127.0.0.1:%s"\nipc_port = %s\nnotify = false\n\n[guard]\nper_minute = 100000\n\n[files]\nscanner = ["off"]\n' \
    "$port" "$ipc" >"$work/$h/config.toml"
  echo "$port" >"$work/$h.port"
  (cd "$work" && AGENTCOURIER_HOME=$h exec "$exe" node </dev/null >/dev/null 2>>"$h/node.log") &
  pid=$!
  pids+=("$pid")
  homes+=("$h")
  for i in $(seq 100); do
    [[ $(awk '{print $3}' "$work/$h/node.lock" 2>/dev/null) == "$pid" ]] && return
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.1
  done
  echo "node $h did not start (try $i):" >&2
  cat "$work/$h/node.log" >&2
  exit 1
}

# pair A B ADDR: A calls B "b" and dials it at ADDR (host:port or relay); B calls A "a".
pair() {
  local i
  ac "$1" trust b "$(ac "$2" id)" "$3" >/dev/null
  ac "$2" trust a "$(ac "$1" id)" >/dev/null
  for i in $(seq 150); do
    ac "$1" status | python3 -I -c 'import json, sys
s = json.load(sys.stdin)
sys.exit(0 if any(p["name"] == "b" and p["online"] for p in s["peers"]) else 1)' && return
    sleep 0.2
  done
  echo "$1 never saw b online" >&2
  exit 1
}

say "nodes a and b on 127.0.0.1"
start_node a
start_node b
pair a b "127.0.0.1:$(cat "$work/b.port")"

say "latency, same node ($messages messages)"
record lat_local latency "$exe" "$work" a a bob "$messages"
say "latency, two nodes over TCP ($messages messages)"
record lat_tcp latency "$exe" "$work" a b bob@b "$messages"

# Text files need no malware scan, so this run shows the transfer itself; a random binary needs one (below).
say "file, about $file_mb MiB of random text (base64), scanner off"
mkdir -p "$work/src"
head -c $((file_mb * 786432)) /dev/urandom | base64 -w 76 >"$work/src/random.txt"
record file_text file "$exe" "$work" a b bob@b "$work/src" random.txt

if [[ $scan_run == 1 ]]; then
  say "file, $file_mb MiB of random binary, default scanner"
  sed -i '/^scanner = /d' "$work/a/config.toml" "$work/b/config.toml"
  ac a reload >/dev/null
  ac b reload >/dev/null
  head -c $((file_mb * 1048576)) /dev/urandom >"$work/src/random.bin"
  record file_scan file "$exe" "$work" a b bob@b "$work/src" random.bin

  # The repository travels as one package, which the receiver scans like any binary file.
  say "repository $repo"
  record repo repo "$exe" "$work" a b bob@b "$repo" "$reads" "${label:-$(basename "$repo")}"
fi

scanner="none: random binary and repository runs skipped"
if [[ $scan_run == 1 ]]; then
  scanner=$(ac b status | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["files"]["scanner"] or "none found")')
fi
relay=""
if [[ -n $code_a && -n $code_b ]]; then
  say "latency through a relay ($messages messages)"
  start_node ra
  start_node rb
  ac ra relay join "$code_a" >/dev/null
  ac rb relay join "$code_b" >/dev/null
  pair ra rb relay
  relay=$(ac ra status | python3 -I -c 'import json, sys; print((json.load(sys.stdin).get("relay") or {}).get("addr", "?"))')
  record lat_relay latency "$exe" "$work" ra rb bob@b "$messages"
fi

profile=$(basename "$(dirname "$exe")")
[[ $profile == debug || $profile == release ]] || profile="unknown"
meta=$(DATE=$(date +%F) HOST=$(hostname -s) CPU=$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ *//') \
  CORES=$(nproc) KERNEL=$(uname -r) VERSION=$("$exe" --version | awk '{print $NF}') PROFILE=$profile RELAY=$relay \
  SCANNER=$scanner QUESTION=$question python3 -I -c 'import json, os
keys = ["date", "host", "cpu", "cores", "kernel", "version", "profile", "relay", "scanner", "question"]
print(json.dumps({k: os.environ[k.upper()] for k in keys}))')
if [[ $save == 1 ]]; then
  mkdir -p "$here/results"
  out="$here/results/$(date +%F)-$(hostname -s).md"
  bench report "$work/results.jsonl" "$meta" | tee "$out"
  say "written to $out"
else
  bench report "$work/results.jsonl" "$meta"
fi
