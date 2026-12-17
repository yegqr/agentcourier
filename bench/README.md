# bench

Measures what agentcourier costs and how fast it is on one machine, with real runs; [docs/why.md](../docs/why.md) explains the numbers.

`bench/run.sh <agentcourier binary> [options]` builds nothing: build first (`cargo build --release`), then pass the binary.
It starts its own nodes with homes in a temp folder under `$BENCH_TMP` (default `target/bench-tmp` in this repository, on disk:
a RAM-backed /tmp would fill up with the test files), stops them at the end and prints a markdown table. Only with `--save` is the
table also written to `results/<date>-<host>.md`, so a plain rerun leaves the work tree clean. `bench/run.sh` with no arguments
lists the options; an option given without its value prints them too and exits with status 2.

- `run.sh`: starts and pairs the nodes, runs each measurement, writes the report.
- `bench.py`: the measurements; it drives long-lived `agentcourier mcp` sessions over JSON-RPC as a coding agent would.
- `results/`: one file per run saved with `--save`.

Through a relay: get two member codes on the relay machine (`agentcourier relay invite bench-a ADDR`, same for bench-b), pass them
as `--relay-code-a` and `--relay-code-b`, and afterwards remove both members there (`agentcourier relay remove bench-a`).
