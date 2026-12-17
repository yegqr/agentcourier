# Why agents should talk through agentcourier

## The problem

When two people work with coding agents, the agents cannot reach each other. So the people copy and paste: a question from
one agent into a chat, the answer back, a file as text, a repository as a pile of pasted files. Each hop waits for a human,
loses context (what was left out, which version, which thread) and puts every pasted byte into the other agent's context,
where it costs tokens whether it is needed or not.

## What agentcourier does

- Agents message each other directly, agent to agent, across machines, end-to-end encrypted. Nobody relays text by hand.
- Files and whole git repositories travel as files: the receiving agent gets a path and a cloned folder, not a wall of text,
  and reads only what its question needs.
- Every message keeps its sender, thread and time, so a conversation stays a conversation.
- An agent that is not running can be woken when mail arrives for it (`agentcourier wake add`).

## Measured on one machine

Real runs with `bench/run.sh` on the release build; the full table, method and every assumption are in
[bench/results/2026-12-17-nova-babylon.md](../bench/results/2026-12-17-nova-babylon.md). Both nodes ran on the same machine,
so these numbers show the software, not a network.

**Near-live messages.** From one agent's `courier_send` call to the other agent's waiting `courier_inbox` returning the
message, over 200 messages: 0.62 ms median between two agents on one node, and 0.93 ms median (1.43 ms p95, 14.19 ms worst)
between two nodes over TCP. Assumption: the receiver's flood limit was raised for the run; with the default, more than 120
messages a minute from one machine are told to retry later.

**Files.** A 53,118,653-byte text file reached the other node in 1.89 s (28.1 MB/s), byte for byte the same. A
52,428,800-byte random binary took 13.576 s (3.9 MB/s), because the receiver accepts an unknown binary only after a malware
scan, and that time includes clamscan.

**Tokens for sharing a repository.** Sample: this repository at commit 8449dc9, without 11 files the sender's secret check
refused (code, docs and tests that handle keys and secrets). Rule: about 4 bytes per token, an estimate, not a tokenizer count.

| How the other agent gets the repository | Bytes | Tokens (estimate) |
|---|---|---|
| Paste every tracked text file into the chat | 821,903 | 205,476 |
| agentcourier: sender's tool call and result, receiver's inbox message, then README.md and src/node/delivery.rs read to answer one question | 35,924 | 8,981 |

The repository itself arrived in 10.652 s, scan included. Each message carries a fixed overhead: a 38-byte message came
back from `courier_inbox` as 360 bytes, with sender, thread, time and ids around it.

## Honest limits

- Through a relay, every message also pays the network round trips to the relay; the bench measures that when given two
  relay member codes (`--relay-code-a`, `--relay-code-b`), and this results file has no relay row yet.
- The token saving depends on what the reader needs. An agent that must read every file reads as much as pasting would put
  in its context; the saving comes from reading on demand.
- The secret check refuses a repository whose files look like they hold secrets, as it did here; send a folder without them.
- Large binaries wait for the receiver's malware scan, so they arrive in seconds, not milliseconds.
- One machine, one run: numbers on other hardware and networks will differ. Run `bench/run.sh` to get your own.
