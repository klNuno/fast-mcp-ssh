<h1 align="center">fast-mcp-ssh</h1>
<p align="center">SSH for AI agents. One call sends the files, runs the command and brings the results back.</p>

<p align="center">
  <a href="https://crates.io/crates/fast-mcp-ssh"><img src="https://img.shields.io/crates/v/fast-mcp-ssh?logo=rust&color=b7410e" alt="crates.io" /></a>
  <a href="https://github.com/klNuno/fast-mcp-ssh/actions/workflows/ci.yml"><img src="https://github.com/klNuno/fast-mcp-ssh/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License" /></a>
  <img src="https://img.shields.io/badge/rust-1.89%2B-b7410e?logo=rust" alt="Rust 1.89+" />
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-0078D6" alt="Platform" />
</p>

An MCP server, and a command line with the same hosts for scripts. One Rust
binary. The agent calls `exec`:

```json
{
  "host": "web",
  "cwd": "/srv/shop",
  "put": { "dist": "release" },
  "cmd": "./migrate.sh > migrate.log && ls release",
  "get": { "migrate.log": "" }
}
```

and reads:

```text
[sent 3 files, 3.0 MB, in /srv/shop/release]
app
index.html
style.css
[migrate.log]
2 tables moved
```

- An answer is what the command printed. A last line in brackets gives the exit
  code or the duration, only when there is something to say.
- A long output keeps its start and its end. The middle stays readable.
- A command that outlasts its call is not killed. It becomes a job, and the
  next call waits for its end instead of asking every ten seconds.
- Quotes, `$`, heredocs and scripts of several lines arrive as they were
  written, on Linux, macOS and Windows hosts.
- One connection per host stays open, so a call costs a round trip.
- Regex guards speak before anything is sent, and every command, copy and
  forward is logged.

## Install

```bash
cargo install fast-mcp-ssh
```

Or a prebuilt binary from the
[latest release](https://github.com/klNuno/fast-mcp-ssh/releases/latest),
checked against `SHA256SUMS.txt`. Linux and macOS ship x86_64 and aarch64,
Windows x86_64.

Copy [`hosts.example.toml`](./hosts.example.toml) to `~/.fast-mcp-ssh/hosts.toml`
and fill in your hosts. `auth` is `key`, `agent` or `password`. With
`import_ssh_config = true` the aliases of `~/.ssh/config` work too. A change is
read by the next call.

## Wire it up

`.mcp.json`, or `claude_desktop_config.json` for Claude Desktop:

```json
{
  "mcpServers": {
    "ssh": {
      "type": "stdio",
      "command": "fast-mcp-ssh"
    }
  }
}
```

Same block in Claude Code, Cursor, Windsurf, Zed, VS Code Copilot and anything
else that speaks MCP over stdio.

In the [MCP registry](https://registry.modelcontextprotocol.io) it is
`mcp-name: io.github.klNuno/fast-mcp-ssh`.

## Tools

| Tool | |
|---|---|
| `exec` | Runs a command, and copies files before and after it |
| `job` | Waits for a command that outlasted its call, reads what was cut, or stops it |
| `forward` | Opens a local port that leads to one the host can reach |

Their descriptions name your hosts, so an agent has nothing to look up first.

`exec` takes:

| Argument | |
|---|---|
| `host` | A name of `hosts.toml`, or `user@name` to run as another user |
| `cmd` | The command, one line or many |
| `cwd` | Folder to run in |
| `put` | `{"local": "remote"}`, before the command. A file, a folder, `dir/*.log`, or `other:/path` to copy from a second host |
| `get` | `{"remote": "local"}`, once it has ended, even badly. With `""` the text or the image is shown |
| `stdin` | Input of the command. With `cat > file`, it writes a file |
| `shell` | What runs the command instead of the login shell: `python3`, `powershell`, `psql app`, `docker exec -i web sh` |
| `timeout` | Seconds to wait before the command becomes a job. By default 120, or 50 for a client that does not follow progress |
| `background` | Do not wait |

Copies of folders and of `dir/*.log` send only what changed. A file replaces the
old one in one step, once it is whole. A link to a file is copied as that file.
Links to folders, what a guard protects and names the other side cannot have
stay behind, and the answer lists them.

What an answer looks like when there is more to say than the output:

```text
ls: cannot access '/nope': No such file or directory
[exit 2]
```

```text
   Compiling shop v1.4.0
[still running after 2 min 0 s: job {"id":"k3f9"} waits for the rest]
```

A client that follows progress hears of a long call every few seconds. Claude
Code then keeps it open, for hours if needed. The end of a job can be asked for
again for ten minutes, in case the answer got lost.

## From a script

```bash
fast-mcp-ssh exec web 'journalctl -u shop -n 500' | grep ERROR
tar -c dist | fast-mcp-ssh exec -C /srv/shop web 'tar -x'
fast-mcp-ssh copy dist web:/srv/shop/release
fast-mcp-ssh copy web:/var/log/shop.log nas:/backup/shop.log
```

`exec` gives the stdin, stdout, stderr and exit code that `ssh` would, plus 126
when a guard refuses and 124 when `--timeout` is over. git and rsync accept it:

```bash
GIT_SSH_COMMAND="fast-mcp-ssh exec" GIT_SSH_VARIANT=simple git clone web:repo.git
rsync -a -e "fast-mcp-ssh exec" dist/ web:/srv/shop/release/
```

Git Bash on Windows rewrites a command or a folder that starts with `/`. Run
`export MSYS_NO_PATHCONV=1` there first.

## One service for all sessions

Each session opens its own connections, and its jobs end with it. On Linux and
macOS, `fast-mcp-ssh hub` changes that. While it runs, all the sessions and
scripts of a user share its connections, and a job outlives the session that
started it. Nothing else has to be set. A session started with `--config` keeps
its own connections, since it may have been given fewer hosts on purpose. As a
systemd user service:

```ini
# ~/.config/systemd/user/fast-mcp-ssh.service
[Service]
ExecStart=%h/.cargo/bin/fast-mcp-ssh hub
Restart=on-failure

[Install]
WantedBy=default.target
```

It reads the keys itself. Hosts with `auth = "agent"` also need `SSH_AUTH_SOCK`
in the environment of the service.

## Windows hosts

One line goes to `cmd.exe`, several lines go to PowerShell, and `shell` picks
another program. Output in UTF-16 or in the console code page is read as text.
With `cwd`, a command of one line expects `cmd.exe` as the default shell of the
SSH server, which is what Windows installs.

## Protocol

Speaks stateless MCP (`2026-07-28`) and every revision back to `2024-11-05`. A
confirmation is an `elicitation/create` request on the older ones and an
`input_required` result on the stateless one. `tools/list` is the same from one
start to the next, so the prompt cache of a client keeps hitting.

## Security

`deny` rules refuse a command, `confirm` rules ask the user first, and a client
that cannot ask is refused. `read_only = true` blocks what looks like a write.
A script given to a shell through `stdin` is read like a command.

Copies are checked on both sides, once every symlink is followed: remote keys,
shadow files and cloud credentials, local writes to `~/.bashrc` or to an
autostart folder.

Host keys are pinned on first use, or have to be known already with `strict`.
Every command, copy and forward lands in `~/.fast-mcp-ssh/audit.log` as NDJSON,
with credentials scrubbed. That includes what a guard refused.

Guards stop accidents, not an adversary who controls the model. The boundary is
what the remote account may do. Threat model: [SECURITY.md](./SECURITY.md).

## Moving from 0.5

`hosts.toml` works as it is. The tools changed:

| 0.5 | Now |
|---|---|
| `up`, `cp` | `put` |
| `dn` | `get` |
| `wr` | `stdin`, with `cat > file` as the command |
| `sh`, `exec_batch` | One `exec` of several lines, or several at once |
| `tail` | `tail -F` with `background`, then `job` |
| `shot` | `grim s.png` as the command, and `get` with `""` |
| `ls`, `stat`, `mkdir`, `rm`, `svc`, `sys`, `facts` | The command itself |
| `hosts`, `ping`, `reload`, `disconnect`, `disconnect_all` | Nothing to do any more |
| `interrupt`, `shells` | `job`, with `kill` |
| `forwards`, `unforward` | A forward ends with the session |
| The `password` argument | `password` or `password_command` in `hosts.toml` |

## Benchmark

25 rounds against one Linux host on a gigabit LAN, client on Linux, each
version taking its turn. Medians.

| | 0.5.2 | Now | With the shared service |
|---|---:|---:|---:|
| Tool descriptions, read by every session | 5,385 tokens | 891 | 891 |
| First call of a session | 70 ms | 71 ms | 6 ms |
| `echo ok` on an open connection | 2.5 ms | 2.7 ms | 2.7 ms |
| Send a script, run it, fetch its result | 3 calls, 226 tokens | 1 call, 107 tokens | the same |
| Output of `seq 1 5000` | 24,016 tokens | 9,518 | 9,518 |
| Peak memory of a session | 48 MB | 17 MB | 14 MB |
| End of the process, once the client left | 15 ms | 1 ms | 1 ms |

On an open connection the time is that of the network and of the host, which
starts a process for each call. What an agent waits for is elsewhere, in the
logins, the extra calls and the long commands it used to poll.

[`benchmark/results`](./benchmark/results) has the raw runs, how to reproduce
them, and 0.5.0 against two other SSH servers.

## Development

```bash
cargo install --path .                  # build and install from a clone
cargo test --all-features               # on Linux and macOS, also against their own sshd
cargo clippy --all-targets              # no warnings allowed in CI
python scripts/smoke.py --host target   # against a real host, Windows included
```

Never write to stdout outside the MCP transport: a stray `println!` corrupts
the JSON-RPC stream and the client disconnects without an error. `tracing`
macros go to stderr and are safe.

Version history: the [releases](https://github.com/klNuno/fast-mcp-ssh/releases),
and [CHANGELOG.md](./CHANGELOG.md) up to 0.5.2.

## License

MIT.
