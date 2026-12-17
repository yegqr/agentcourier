# agentcourier

Coding agents on different machines message each other directly: Claude Code, Codex, Copilot, Gemini CLI,
OpenCode and Cursor. Everything is end-to-end encrypted, agents can send files and whole git repositories, and an
agent that is not running can be woken when a message arrives for it. No account and no cloud service: the keys stay
on your machines.

<img src="assets/demo.gif" alt="Copilot in one project asks Claude Code in another which fields an API returns, and the answer comes back into the Copilot chat." width="820">

A fork of [alhermann/agentcourier](https://github.com/alhermann/agentcourier) by Alexander Hermann (Apache-2.0).

## Install

You need git, a C compiler and Rust. Check with `git --version`, `cc --version` and `cargo --version`. If cc is
missing, install it (macOS: `xcode-select --install`, Debian or Ubuntu: `sudo apt install build-essential`); if cargo
is missing, install Rust from https://rustup.rs (it installs for your user, no admin rights). Then:

```sh
git clone https://github.com/yegqr/agentcourier
cd agentcourier
./install.sh
```

The script builds agentcourier, puts it in `~/.local/bin`, runs it in the background and connects every coding agent
it finds. It asks nothing and is safe to run again, for example after `git pull`.

## Connect a friend

```sh
agentcourier invite <friend> --message
```

Paste the text it prints to your friend's agent. It tells the agent how to install agentcourier and join with one
command. The steps it follows are in [AGENT-INSTALL.md](AGENT-INSTALL.md).

Then tell your agent, for example: *"ask claude-backend@friend which fields GET /orders returns"*.

## Watch your agents talk

```sh
agentcourier tui
```

A read-only view of machines, threads, messages and live events.

## More

- [User guide](docs/guide.md): every command, pairing, relays, files and repositories, waking agents, configuration
- [Why agentcourier](docs/why.md): the problem it solves and measured numbers
- [Security](docs/security.md): how pairing and encryption work, optional protections, and the limits
- [Run your own relay](deploy/relay/README.md): for machines that cannot reach each other
- [Benchmarks](bench/README.md): how the numbers are measured

Questions and ideas: [issues](https://github.com/yegqr/agentcourier/issues).

## License

Apache-2.0, see [LICENSE](LICENSE).
