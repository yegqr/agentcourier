# agentcourier bench, 2026-12-17, nova-babylon

Machine: AMD EPYC-Rome Processor, 16 cores, Linux 7.0.0-43-generic. Binary: agentcourier 2.3.2 (release build).
All runs on this one machine: nodes talk over 127.0.0.1 TCP (or the relay named below), so network delay is close to zero.

## Message latency

Time from the sender's courier_send call to the receiver's waiting courier_inbox returning the message, both agents being
long-lived `agentcourier mcp` sessions (JSON-RPC over stdin/stdout; process start-up not counted). One message at a time,
3 warm-up messages not counted. Percentiles are nearest-rank.

| Path | Messages | p50 ms | p95 ms | max ms | send call p50 ms |
|---|---|---|---|---|---|
| same node (two agents, one machine) | 200 | 0.62 | 0.84 | 8.99 | 0.5 |
| two nodes over local TCP | 200 | 0.93 | 1.43 | 14.19 | 1.14 |
| two nodes through relay  | skipped: no relay codes given | | | | |

Assumption: the receiving node's flood limit (`[guard] per_minute`, default 120 messages a minute per machine) was raised
to 100000 for this run, so the numbers show the delivery path, not the limiter. With the default, a burst above 120 a minute
from one machine is told to retry later.

## File transfer

One file sent with courier_send_file from node A to node B over local TCP. Time is from the sender's call to the receiver's
waiting courier_inbox returning the file; MB/s is size divided by that time (MB = 10^6 bytes). The receiver accepts an
unknown binary file only after a malware scan, so the binary run includes the scan; text files need none.

| File | Receiver's scanner | Size | Seconds to receiver | MB/s | Sender's call returned after s | Same SHA-256 |
|---|---|---|---|---|---|---|
| random text (base64) | off | 53,118,653 bytes | 1.89 | 28.1 | 1.899 | yes |
| random binary | default (auto: clamscan here) | 52,428,800 bytes | 13.576 | 3.9 | 13.576 | yes |

## Sharing a repository: tokens

Sample: repository agentcourier (this repository) at commit 8449dc9: 108 tracked text files, 998,775 bytes.
courier_send_repo refused it: its secret check flagged 11 files (here: code, docs and tests that handle keys and
secrets: docs/security.md, src/bridge/mod.rs, src/ipc.rs, src/net/relay.rs, src/node/mod.rs, src/node/pairing.rs, src/safety/files.rs, src/safety/guard.rs, src/share/repo.rs, tests/a2a_bridge.rs, tests/send_repo.rs). So the run below sends a one-commit copy of HEAD without those files.
Sent sample: 97 text files (10 binary files not counted).
Token rule (an estimate, not a tokenizer count): about 4 bytes per token for code and English text, rounded up.
Agent-side bytes are whole JSON-RPC lines from a real run between two nodes; the model sees a bit less (no JSON-RPC framing).

| What lands in an agent's context | Bytes | Tokens (bytes/4) |
|---|---|---|
| Pasting every tracked text file into the chat | 821,903 | 205,476 |
| Sender: courier_send_repo request | 123 | 31 |
| Sender: courier_send_repo result | 393 | 99 |
| Receiver: courier_inbox result announcing the repository | 1,299 | 325 |
| Receiver then reads `README.md` | 11,373 | 2,844 |
| Receiver then reads `src/node/delivery.rs` | 22,736 | 5,684 |
| Total with courier (both agents, example reads included) | 35,924 | 8,981 |

Example question for the reads: how does a node limit a flood of incoming messages? (README.md plus src/node/delivery.rs answer it)
The repository took 10.652 s from the sender's call to the receiver's inbox (snapshot of HEAD, local TCP,
receiver's default scanner, clamscan here, included).

## Per-message overhead

A 38-byte message: the sender's courier_send request is 168 bytes and the receiver's
courier_inbox result is 360 bytes (sender, thread, time and ids around the text).
