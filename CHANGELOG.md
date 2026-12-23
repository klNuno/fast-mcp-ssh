# Changelog

## Unreleased

A rewrite, around what agents were seen doing over 45,000 calls. `hosts.toml`
works as it is. The tools do not: the README has a table of what replaces what.

### Added

- `exec` copies files with the command. `put` sends them before it runs and
  `get` brings them back once it has ended, even badly. Both take files,
  folders, `dir/*.log` and a second host (`other:/path`), and send only what
  changed. An image comes back as an image.
- `exec` takes `cwd`, `stdin` and `shell` (`python3`, `powershell`, `psql app`,
  `docker exec -i web sh`), and `user@host` runs as another user. The text of
  the command reaches the host untouched, so nothing in it needs escaping.
- `job` waits for a command that outlasted its call, and returns what it
  printed since the last look. Cut output is read there too.
- The same for scripts: `fast-mcp-ssh exec`, `copy`, `job`, `hosts` and
  `forward`, with the stdin, stdout, stderr and exit code that ssh would give.
  git and rsync accept it as their ssh.
- `fast-mcp-ssh hub`, an optional service for Linux and macOS that shares its
  connections and jobs between all the sessions and scripts of a user.
- `password` and `password_command` in `hosts.toml`.
- Clients that follow progress hear of a long call, which keeps it alive there.

### Changed

- Three tools instead of 26, `exec`, `job` and `forward`. Their descriptions
  name the configured hosts, so no call is spent on finding them.
- An answer is what the command printed, as text. A last line in brackets
  gives the exit code, the duration or the way to the rest, only when there is
  something to say. The `output` setting has no effect any more.
- A command that outlasts its `timeout` is not killed, it goes on as a job.
- `hosts.toml` is read again when it changes. A file that no longer loads
  leaves the previous one in use.
- `truncate_bytes` defaults to 16 KB and `max_connections_per_host` to 8.
- The audit log also has the folder, the shell and the size of the input, and
  hides more kinds of credentials.
- A session takes less than half the memory it did.
- A login goes on when the call that asked for it is given up, and a host that
  is down fails all the calls that wait for it at once.

### Fixed

- A call that its client gives up stops the command and all it started. This
  includes root logins before OpenSSH 9.8, where sshd ignores signals.
- A process left in the background no longer holds the call until its timeout.
- The program ends as soon as its client leaves. It could take several seconds.
- Output of Windows programs in UTF-16 or in the console code page is read as
  such, and PowerShell errors are text, not CLIXML.
- An RSA key held by an ssh-agent logs in to hosts that refuse SHA-1.
- A local path is judged by where its links lead even if several of its folders
  do not exist yet.
- In `~/.ssh/config`, the lines after an `Include` still belong to the `Host`
  they stand in.

### Removed

- The persistent shells (`sh`), `shot`, `tail`, `svc`, `sys`, `facts` and the
  small file tools, which `exec` replaces.
- Passwords as an argument of a call: they ended up in transcripts.

## 0.5.2 - 2026-12-17

### Added

- `local_read_allow` / `local_write_allow` in the guards block: the operator can
  name one file, or one directory subtree, that `up` may read or `dn` and `shot`
  may write despite the sensitive-path banks. Entries are resolved and validated
  at config load; a glob, a filesystem root or the home directory is refused.
  Until now a blocked local path had no way out at all, so a deploy that had to
  ship a `.key` simply stopped.

### Changed

- `guard_blocked` errors hint `recovery: "edit_config"`, not `"ask_user"`. No
  answer given back through a tool call can lift a guard, and callers were
  spending a round trip collecting an approval they could not use.
- `fast-mcp-ssh check` compiles the guards instead of stopping at the parse, so
  a bad guard regex or an invalid allowlist entry fails there rather than at the
  next server start. It also logs `host_guard_overrides`, the number of hosts
  whose own block replaces `[defaults.guards]`.

### Fixed

- `up` and `cp` onto a path that already exists failed with `sftp: Failure:
  Failure` against OpenSSH and left `<path>.partial` behind: SFTP v3 rename
  never overwrites. The final move now uses `posix-rename@openssh.com`, an
  atomic replace, when the server advertises it, and otherwise removes the old
  file before renaming, which is not atomic. A failed move removes the
  `.partial`. A new path still costs one plain rename.

### Security

- `up` sent a private key named without a known extension, such as the
  server's own `~/.fast-mcp-ssh/keys/<host>`, to any host. The local read guard
  now also refuses a file whose first 8 KiB hold a `-----BEGIN ... PRIVATE
  KEY-----` or PuTTY key header, whatever its name.
- `up` and `dn` can no longer read or write the server's own files: its config
  directory, the loaded config file, every configured key and the audit log.
  A `dn` over `hosts.toml` followed by `reload` could rewrite the guards. No
  allowlist entry opens these, and `check` refuses one that tries.
- A symlink given as the local path of `up` or `dn` is judged by the file it
  points at, dangling links included. Only its directory used to be resolved,
  so a link named `notes` could stand in for any protected file.

## 0.5.1 - 2026-09-24

### Added

- `max_connections_per_host` (default 2). A burst of `exec` that fills every
  channel slot on a host opens a second SSH connection instead of queueing,
  since sshd caps channels per connection. 16 parallel `exec` of a 0.5 s
  command: 1.5 s before, 0.51 s now. The extra connection closes after two idle
  minutes.

### Changed

- Truncated output keeps its end as well as its start, and the marker counts
  every byte the command printed. Past `max_capture_bytes` it used to report
  only what had been captured: 254 KB cut on a 1.1 MB output.

### Fixed

- Bursts of `exec` failed now and then with `Failed to open channel
  (ConnectFailed)`: sshd frees a channel slot after the client has already
  reused it ("no more sessions"). A call now keeps its slot until the server's
  `Close`, and a refused open is retried.
- A call queued for a channel slot waited on the semaphore alone and missed a
  channel parked by the pre-warm task in the meantime, costing a whole command
  length.
- `sh` output no longer carries `\e[?2004h`/`\e[?2004l` from bash 5.1+ readline.

## 0.5.0 — 2026-08-13

### Added

- MCP revision `2026-07-28`, negotiated per peer, alongside every revision back
  to `2024-11-05`.
- Confirmations over multi round-trip requests on `2026-07-28` peers (SEP-2322):
  the call returns `input_required`, the client answers and retries it. Older
  peers keep `elicitation/create`.
- Task handles for long calls when the client declares the extension
  (SEP-2663): `exec` past its timeout, `tail` with `follow=true`.
- `tools/list` carries `ttlMs` and `cacheScope` on peers that read them.

### Changed

- `tools/list` is sorted by name. The order came from a hash map, so it moved
  between processes and defeated prompt caching.
- `exec_batch` asks for every distinct guard pattern in one round trip instead
  of one per pattern.
- `rmcp` 3.0 to 3.1.2.

## 0.4.5 — 2026-08-07

- `server.json` description now fits the MCP registry's cap.

## 0.4.4 — 2026-08-07

- Lib target added, so docs.rs has something to render.

## 0.4.3 — 2026-08-03

- **Security**: `tail` read remote paths with no guard. It now runs the same
  checks as `dn`, string then resolved, and refuses a path it cannot resolve.
- `russh` 0.62.4 to 0.62.5.

## 0.4.2 — 2026-07-29

- `cp`: host-to-host file copy over two spliced SFTP sessions.
- `shot`: remote screenshot, downscaled and re-encoded before it is returned.

## 0.4.1 — 2026-07-29

- Published to the MCP registry on tag.

## 0.4.0 — 2026-07-29

- First release with the current tool surface.
