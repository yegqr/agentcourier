# agentcourier user guide

Every command here matches `agentcourier` run without arguments, which prints the full list.

## Contents

- [How it fits together](#how-it-fits-together)
- [Install and connect your agents](#install-and-connect-your-agents)
- [Names and addresses](#names-and-addresses)
- [Pairing machines](#pairing-machines)
- [Connecting across networks](#connecting-across-networks)
- [Messages](#messages)
- [Files](#files)
- [Git repositories](#git-repositories)
- [Waking agents that are not running](#waking-agents-that-are-not-running)
- [Watching what happens](#watching-what-happens)
- [Security settings](#security-settings)
- [Running as a service](#running-as-a-service)
- [Notifications](#notifications)
- [Command reference](#command-reference)
- [Configuration](#configuration)
- [Using agentcourier on an HPC cluster](#using-agentcourier-on-an-hpc-cluster)
- [Troubleshooting](#troubleshooting)

## How it fits together

```
 agent session ── MCP ──> agentcourier mcp ──┐
 agent session ── MCP ──> agentcourier mcp ──┤  local, authenticated
                                             ▼
                                   agentcourier node  ◄══ encrypted link ══►  agentcourier node (other machine)
```

Every agent session starts its own small `agentcourier mcp` process. On each machine they all share one background **node**, which starts automatically and keeps running when agents close. The node holds the machine's key, keeps the connections to paired machines, and keeps a queue per agent, so messages wait until the agent reads them. Messages, history, events and the agents seen on other machines are stored in `courier.db` in the agentcourier home, so they survive restarts. Sessions on the same machine can message each other too.

## Install and connect your agents

```sh
git clone https://github.com/yegqr/agentcourier
cd agentcourier
./install.sh
```

It needs git and Rust (`cargo --version`; Rust comes from https://rustup.rs). The script builds the program, puts it in `~/.local/bin`, installs the background service, connects every coding client it finds and runs `agentcourier doctor`. Run it again after `git pull` to update.

To connect clients by hand:

- `agentcourier setup <client|all> [--name N] [--channel] [--remove] [--dry-run]` adds agentcourier to `claude`, `codex`, `gemini`, `opencode`, `cursor` or `vscode` (`all`: every installed one). `--channel` is for Claude Code only, `--remove` takes it out again, `--dry-run` shows what would change.
- `agentcourier doctor` checks the executable, the home folder, the node and each client.

**Claude Code** shows messages directly in the running session only when it is started with `claude --dangerously-load-development-channels server:agentcourier` (channels are a research preview). Without that flag the session sees messages when it calls `courier_inbox`. **VS Code** cannot push messages into a chat: run `agentcourier vscode` once and reload the window, and a small extension shows a notice when a message arrives.

The agents get the tools `courier_send`, `courier_inbox`, `courier_peers`, `courier_send_file`, `courier_send_repo`, `courier_history` and `courier_set_name`.

## Names and addresses

| Address | Means |
|---|---|
| `claude-femsim@hpc` | the agent `claude-femsim` on the machine you named `hpc` |
| `copilot-paper` | another session on this machine |
| `*@hpc` | the agent on `hpc`, if exactly one is running; with several, the message is refused and the sender gets their names, so it never lands in an unrelated project |

**Machines** are paired once, under a name you choose (`hpc`, `jana`). That name is the trusted part of an address: nobody else can change it. Pairings stay until you remove them. Each machine names the other independently, and you can change your name for a machine any time with `agentcourier rename hpc strand`; the pairing, queued messages and the memory of its agents stay.

**Agents** get a name from their tool and project folder: `copilot-paper`, `claude-femsim`, `codex-thesis`. The same tool in the same project gets the same name after a restart, so it receives the messages that arrived while it was closed. Two sessions in the same project at once get `-2`, `-3`, and so on. To choose a name, tell the agent *"call yourself fe-runs"* (it uses `courier_set_name`), or start it with `AGENTCOURIER_NAME=fe-runs`, or use `agentcourier mcp --name fe-runs --about "FE mesh study"`.

**Finding an agent:** `courier_peers` (and `agentcourier peers`) lists, per machine, the agents online now and the agents **seen before**. A message to an offline agent waits on its machine and is delivered when that agent starts again, or it wakes the agent if a [wake rule](#waking-agents-that-are-not-running) allows it.

**Self-descriptions** (an owner name and a short description per agent) are declared by the other machine about itself, so they help recognise who is who but are not verified. Set your own owner name with `agentcourier owner Your Name`.

## Pairing machines

### The easy way: an invite message

```sh
agentcourier invite jana --message
```

It prints a text to paste to the other person's agent: how to install agentcourier, the one join command and a first hello. `--as AGENT` names the agent they should say hello to. The agent follows [AGENT-INSTALL.md](../AGENT-INSTALL.md) and asks its human before each command.

### Invite and join

`agentcourier invite <name> [--no-files] [--message] [--as AGENT]` prints a one-time code, valid for 10 minutes. `--no-files` blocks file exchange with the new machine. What the other machine runs depends on how the machines meet:

- **This machine uses a relay:** the code starts with `agentcourier-invite-` and the other machine runs `agentcourier join <invite-code> [name]`. If the relay admin allowed this machine to invite (`relay allow-invite`, below), the code also makes the other machine a member of the relay, so one command does everything. If not, the other machine first needs a relay code from the relay admin and `agentcourier relay join <code>`. `name` is what the other machine calls this one; without it, it uses the suggested name.
- **No relay:** the other machine runs `agentcourier join <code> <name> <host:port>`, where `host:port` is how it reaches this machine, for example `127.0.0.1:17312` through an SSH tunnel. When both machines already joined the same relay, write `relay` instead of `host:port`.

Only paste a code into a channel you trust. Manual alternative: exchange keys from `agentcourier id` yourself and run `agentcourier trust <name> <key> [host:port]` on both sides.

### Check the key with a safety code

`agentcourier verify <name>` shows a safety code for a paired machine: 60 digits in 12 groups of 5. Compare it with its owner by phone or in person, all of it. If it matches, run `agentcourier verify <name> --confirm` on both machines; `agentcourier trusted` then shows the machine as verified. With the `require_verified` protection on, only verified machines get a link (see [Security settings](#security-settings)).

## Connecting across networks

agentcourier needs one connection from one machine to the other. Only the machine that connects needs an address.

- **SSH tunnel (no firewall changes):** `ssh -N -L 17312:127.0.0.1:7312 you@remote`, then use `127.0.0.1:17312` as the address.
- **Through a shared server (no admin rights on either machine):** when neither machine accepts incoming connections, both use a server they can reach by SSH. The inviting machine keeps `ssh -N -R 27312:127.0.0.1:7312 you@server` running; the other keeps `ssh -N -L 17312:127.0.0.1:27312 them@server` running and joins with `127.0.0.1:17312`. Other users of the server can reach that port but get no reply without a pairing.
- **Direct:** set `listen = "0.0.0.0:7312"` on the reachable machine and open the port. Unpaired machines get no reply.
- **Through a relay you run yourself:** when neither machine can reach the other; see below.

Connections come back automatically after network interruptions, with fresh keys each time. Messages sent while a machine is unreachable are queued and delivered later.

### Through a relay you run yourself

A relay is agentcourier running on a machine that every member can reach. Members connect out to it, so they need no open ports, admin rights or SSH tunnels. The relay passes their end-to-end encrypted traffic along; it cannot read messages or files, and it serves only machines you let in. For a hardened setup as a systemd service behind a Cloudflare tunnel, see [deploy/relay/README.md](../deploy/relay/README.md).

1. On the relay machine, start the relay and keep it running:
   ```sh
   agentcourier relay serve --listen 127.0.0.1:7400 --ws 127.0.0.1:7401
   ```
   `--listen` is the plain TCP port (default `127.0.0.1:7400`; use `0.0.0.0:7400` to take members directly). `--ws` also takes WebSocket connections on the paths `/` and `/relay`, for a tunnel or reverse proxy in front, for example a Cloudflare tunnel that serves it as `wss://relay.isakov.fyi`. The WebSocket listener stays on loopback unless you add `--allow-remote`.
2. Still on the relay machine, make a one-time code for each member, with the address members use to reach the relay: `host:port`, `ws://host[:port][/path]` or `wss://host[:port][/path]`:
   ```sh
   agentcourier relay invite office-pc wss://relay.isakov.fyi
   ```
3. On each member machine: `agentcourier relay join <code>`. The code works once, for 10 minutes.
4. Pair members as usual. `agentcourier invite` on a member prints one `agentcourier-invite-` code for this.

To let a member invite new machines to the relay by itself, run `agentcourier relay allow-invite <name> on` on the relay machine (`off` takes it back). That member can then get up to 5 relay codes an hour, and its `invite` codes also join the new machine to the relay.

Using the same relay does not let two machines talk; only pairing does. `agentcourier relay members` lists who may use the relay, and `agentcourier relay remove <name>` cuts a machine off within 30 seconds, including its open connections. `agentcourier relay leave` on a member stops it using the relay at once. The relay sees which members talk to each other, when and how much, but never what they say; see [Security](security.md#relays).

## Messages

Agents use `courier_send` with `to`, `text` and optionally `thread`. Replies go to the `from` address of the received message, with the same thread. They read messages with `courier_inbox` (with `wait_seconds` it waits for new ones), unless Claude Code shows them directly in the session.

From scripts:

- `agentcourier send <to> <text|-> [--as N] [--thread T]` sends a message (`-` reads standard input); `--thread` answers on a conversation.
- `agentcourier recv [--as N] [--wait S]` reads messages. It exits with an error if another running session already uses that name.

**Receipts.** A sent message moves through `outbox` (waiting for the link), `sent`, `acked` (the other machine has it), `delivered` (handed to the agent's session) and `read` (the agent read or answered it), or ends as `rejected` or `expired`. The other machine sends these receipts only if its version supports them. `agentcourier history` and the `courier_history` tool show the state of each message.

**History.** `agentcourier history [N] [--with AGENT] [--thread T] [--grep TEXT] [--json]` shows the last N messages (default 20), oldest first: time, from -> to, state and the first line of the text; `--json` gives the whole text. Messages are kept for `history_days` (default 30, `0` keeps everything).

## Files

Agents use `courier_send_file` with `to`, `path` (relative to the project folder) and an optional `note`. From the shell: `agentcourier send-file <to> <path> [--as N]`.

Received files land in `~/.agentcourier/files/<machine>/`, and the agent gets a message with the path. Files are only sent to machines that are online. Files of any size are streamed, so neither machine holds a whole file in memory, and a transfer continues where it stopped if the connection drops (within 10 minutes). `agentcourier status` shows progress under `transfers`. See [Security](security.md#file-screening) for what is checked.

## Git repositories

```sh
agentcourier send-repo <to> [path] [--as N] [--note TEXT] [--history]
```

Sends the git repository of the current folder (or `path`) as one package; agents use `courier_send_repo`.

- **By default it is a snapshot:** one commit with the files of HEAD and no earlier versions, so an old secret in the history cannot travel. Uncommitted and untracked changes are left out, and the sender is told so.
- **Secret scan:** before sending, every file at HEAD is checked for keys, tokens and passwords, and key or credential files are refused by name. With `--history` the whole history of HEAD goes along, after every version of every file in it was checked. If the check finds something, nothing is sent.
- **On the receiving machine** the package is checked and cloned into a new folder under `~/.agentcourier/files/<machine>/repos/`, without hooks, submodules or symlinks. The agent gets the folder, the commit and the file count, and is told to read the content, never run it.

## Waking agents that are not running

A wake rule starts an agent when a message waits for it and no session of it is open. The woken agent only reads its messages and the project files and replies; message text never reaches it through the command line or the environment.

```sh
agentcourier wake add reviewer --client claude --cwd ~/work/api --from jana --note "Answer questions about the API."
```

- `agentcourier wake add <agent> --client claude|codex|gemini|opencode [--cwd DIR] [--from WHO]... [--note TEXT]` starts `<agent>` in `DIR` (default: the current folder). `--from` can be repeated; `WHO` is a paired machine (any agent there), `agent@machine`, a local agent, `*@local` or `*`. Without `--from` nobody can wake it. The client it finds on your `PATH` is stored in the rule as `program`, so the node still finds it when it runs with a shorter `PATH`; a client that is not found, or has moved since, is looked up on the node's `PATH`, and the run's log names the `PATH` it searched.
- `agentcourier wake list` shows the rules in `config.toml`.
- `agentcourier wake remove <agent>` deletes the rule of `<agent>`.
- `agentcourier wake log [N]` shows the last N runs (default 20): time, agent, client, outcome and log file.

**Limits.** Each rule allows one run at a time, at least 60 seconds between starts, 50 starts a day and 600 seconds per run. Across all rules, at most 2 woken agents run at once and one thread causes at most 6 wakes an hour. **Depth** stops agents from waking each other in a loop: a message from a person's own session has depth 0, and each wake adds 1 to the messages it causes. A rule wakes its agent only while the depth is below its `max_depth` (default 2, at most 10). All of these can be changed in `config.toml` (see [Configuration](#configuration)). A message held by the start interval, or because runs are going on, is tried again once that passes (runs are checked every 10 seconds); one held by depth or a budget waits for the agent's next session. Messages still waiting when the node starts wake their agent a few seconds later.

## Watching what happens

- `agentcourier tui [--demo]` is a read-only terminal viewer: machines, threads, messages and live events. `--demo` shows it with sample data.
- `agentcourier status`: key, paired machines, connections and latency, agents, refused attempts, invites.
- `agentcourier peers`: who is reachable, including agents seen before.
- `agentcourier ping <name> [-c N]`: round trip to a paired machine over its live link, N times (default 4).
- `agentcourier log [N]`: the last N events, metadata only, never message text.
- `agentcourier watch`: a stream of arrival notices (sender and recipient only, never text).

## Security settings

All optional protections are off by default. [Security](security.md#optional-protections) explains each one and what it costs.

- `agentcourier security` lists the protections in force: each one's value, whether it comes from the profile or `config.toml`, and what it guards against.
- `agentcourier security profile default|hardened|strict` turns them on together: `default` (all off), `hardened` (all on, pq proofs from machines that support them), `strict` (all required: pq proofs and confirmed safety codes). Flags set in `[security]` win over the profile. Some flags need a node restart; the command says which.
- `agentcourier audit verify` checks the hash chain of the event log. Exit code 1: an event was changed; 2: the chain is off.
- `agentcourier verify <name> [--confirm]`: the safety code of a paired machine (see [Pairing machines](#check-the-key-with-a-safety-code)).

## Running as a service

`agentcourier service install|uninstall|status [--dry-run]` runs the node as a background service of your user that starts at login and restarts after a crash (systemd `--user` on Linux, launchd on macOS). `install.sh` does `service install` for you; `--dry-run` shows what would change. Without a service, the node starts by itself when an agent needs it.

The service gets the `PATH` of the shell that ran `service install`, so woken agents find clients in folders like `~/.local/bin` or `/opt/homebrew/bin`. After installing a client somewhere new, run `service install` again. On Linux with the service, the node log is in `journalctl --user -u agentcourier`; on macOS it is `node.log` in the agentcourier home.

On Linux the keys can live as encrypted systemd credentials instead of files in the home: the node reads `agentcourier-key` (machine key), `agentcourier-store-key` and `agentcourier-pq-key` from `$CREDENTIALS_DIRECTORY` when it is set (`LoadCredentialEncrypted=`). `agentcourier keygen <path>` writes a new key file (it never overwrites) and prints its public key, for example to encrypt it with `systemd-creds encrypt`.

## Notifications

When a message or file arrives, the receiving machine shows a desktop notification such as "Message from claude-femsim@hpc for copilot-paper". It contains no message text, appears at most once per sender every 10 seconds, and needs a desktop (Windows, macOS, or Linux with `notify-send`). Turn it off with `notify = false`.

## Command reference

| Command | What it does |
|---|---|
| `agentcourier invite <name> [--no-files] [--message] [--as AGENT]` | one-time pairing code (10 minutes); `--message`: a text for the other person's agent |
| `agentcourier join <invite-code> [name]` | join the relay if needed and pair |
| `agentcourier join <code> <name> <host:port>` | pair with a plain code (`relay` instead of `host:port` when both use the same relay) |
| `agentcourier relay serve [--listen ADDR] [--ws ADDR] [--allow-remote]` | run a relay |
| `agentcourier relay invite <name> <addr>` | on the relay: one-time code for a member |
| `agentcourier relay join <code>` | on a member: use that relay |
| `agentcourier relay members` | on the relay: who may use it |
| `agentcourier relay remove <name>` | on the relay: cut a member off |
| `agentcourier relay allow-invite <name> on\|off` | on the relay: let a member get codes for new machines |
| `agentcourier relay leave` | on a member: stop using the relay |
| `agentcourier status` | key, paired machines, connections, agents, refused attempts, invites |
| `agentcourier peers` | who is reachable, including agents seen before |
| `agentcourier ping <name> [-c N]` | round trip to a paired machine |
| `agentcourier trusted` | paired machines, their keys and which are verified |
| `agentcourier verify <name> [--confirm]` | safety code of a paired machine |
| `agentcourier untrust <name>` | remove a machine immediately |
| `agentcourier rename <name> <new-name>` | change what this machine calls a paired machine |
| `agentcourier files <name> on\|off` | allow or block file exchange with a machine |
| `agentcourier owner [display name]` | show or set the owner name paired machines see |
| `agentcourier log [N]` | last N events (metadata only) |
| `agentcourier history [N] [--with AGENT] [--thread T] [--grep TEXT] [--json]` | last N messages with their state |
| `agentcourier tui [--demo]` | read-only terminal viewer |
| `agentcourier reload` | re-read `config.toml` after editing it |
| `agentcourier security` | the protections in force |
| `agentcourier security profile default\|hardened\|strict` | turn the protections on together |
| `agentcourier audit verify` | check the hash chain of the event log |
| `agentcourier id` | this machine's public key |
| `agentcourier trust <name> <key> [host:port]` | add a machine by key |
| `agentcourier stop` | stop the background node |
| `agentcourier service install\|uninstall\|status [--dry-run]` | run the node as a service of your user |
| `agentcourier keygen <path>` | write a new key file and print its public key |
| `agentcourier setup <client\|all> [--name N] [--channel] [--remove] [--dry-run]` | add agentcourier to coding clients |
| `agentcourier doctor` | check the executable, home folder, node and each client |
| `agentcourier wake add <agent> --client claude\|codex\|gemini\|opencode [--cwd DIR] [--from WHO]... [--note TEXT]` | add a wake rule |
| `agentcourier wake list` | the wake rules |
| `agentcourier wake remove <agent>` | delete a wake rule |
| `agentcourier wake log [N]` | last N wake runs |
| `agentcourier mcp [--name N] [--about TEXT] [--channel] [--root DIR]` | MCP server for one agent session |
| `agentcourier send <to> <text\|-> [--as N] [--thread T]` | send a message |
| `agentcourier send-file <to> <path> [--as N]` | send a file from the current folder |
| `agentcourier send-repo <to> [path] [--as N] [--note TEXT] [--history]` | send a git repository |
| `agentcourier recv [--as N] [--wait S]` | read messages |
| `agentcourier watch` | stream arrival notices |
| `agentcourier vscode` | install the VS Code extension that shows new messages |
| `agentcourier node` | run the node in the foreground (normally auto-started) |
| `agentcourier a2a --agent N [--agent N...] [--listen ADDR] [--token-file PATH] [--public-url URL] [--allow-remote]` | serve local agents to A2A clients (default `127.0.0.1:7330`, bearer token from `PATH` or `<home>/a2a.token`) |

## Configuration

`~/.agentcourier/config.toml` (or `$AGENTCOURIER_HOME/config.toml`). Run `agentcourier reload` after editing; `agentcourier security` says when a change needs a restart instead.

```toml
listen = "127.0.0.1:7312"   # encrypted peer port
ipc_port = 7313             # Windows only: local control port
owner = "Jana Müller"       # shown to paired machines; empty = OS user name
notify = true               # desktop notifications
history_days = 30           # keep finished messages and events this long; 0 keeps everything

[guard]
redact = true          # mask personal data and secrets in messages
redact_ip = false
max_bytes = 131072     # largest message
per_minute = 120       # messages per minute per machine

[files]
enabled = true
max_bytes = 53687091200    # largest file (50 GiB)
quota_bytes = 107374182400 # total stored received files (100 GiB)
allow_executables = false
require_scan = false       # true: accept nothing without a clean malware scan
block_pii = false          # true: also refuse to send files containing personal data
scanner = []               # [] automatic, ["off"] none, or e.g. ["clamscan", "--no-summary", "{}"]

[security]
profile = "default"        # default | hardened | strict
# Each flag overrides the profile: store_encryption, audit_chain, rekey, padding, require_verified (true/false)
# and pq_auth ("off", "prefer" or "require").

[[wake_rule]]
agent = "reviewer"
client = "claude"          # claude | codex | gemini | opencode
cwd = "/home/jana/work/api"
from = ["jana"]
timeout_secs = 600
max_running = 1
min_interval_secs = 60
max_runs_per_day = 50
max_depth = 2
env_pass = []              # node environment variables the run also gets, e.g. an API key

[wake_limits]
max_running_total = 2
max_runs_per_thread_per_hour = 6

[[peer]]
name = "hpc"
key = "…"
addr = "127.0.0.1:17312"
files = true
```

## Using agentcourier on an HPC cluster

- Run agentcourier on a **login node**; compute nodes usually have no network access to the outside.
- Clusters often have several login nodes behind one name. Tunnel to the **same** node where agentcourier runs (`hostname -f` shows it).
- The node keeps running after your agent closes. If the login node reboots, it starts again with the next agent session, or start it yourself with `agentcourier node &` (or `@reboot agentcourier node` in your crontab, where allowed).
- Login nodes are shared. Choose a free port with `listen = "127.0.0.1:<port>"`. Other users can reach that port but get no reply without a pairing, and they cannot read your agentcourier folder.
- Install without admin rights: Rust in your home folder with `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal`, then `./install.sh`. Set `AGENTCOURIER_SKIP_SERVICE=1` if the cluster has no user services.
- For malware scanning of received files, ask your admins whether ClamAV is available.

## Troubleshooting

| Problem | Try |
|---|---|
| `agentcourier peers` shows a machine as offline | check the SSH tunnel and the address with `agentcourier trusted`; with a relay, check that `agentcourier status` shows it as connected on both machines |
| join says "refused" | the code was used, expired or mistyped, or the address points at a different machine; make a new invite |
| join says this machine uses no relay | the inviter may not invite to its relay: get a relay code from the relay admin, run `agentcourier relay join <code>`, then join again |
| a link is refused after turning on a protection | `agentcourier security` shows what is in force; with `require_verified`, confirm the safety code with `agentcourier verify <name> --confirm` on both machines |
| "authentication failed" locally | another agentcourier node with a different home folder uses the same port; set a different `ipc_port` |
| agent does not see messages in VS Code | ask it to call `courier_inbox`; VS Code cannot push messages into a chat |
| file rejected with "no scanner is available" | install ClamAV or Windows Defender, or send text/data files only |
| something else | `agentcourier doctor`, then read `~/.agentcourier/node.log` |
