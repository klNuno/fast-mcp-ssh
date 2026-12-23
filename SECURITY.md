# Security policy

## Reporting a vulnerability

Report privately through GitHub Security Advisories on this repository
("Security" tab, "Report a vulnerability"). Do not open a public issue for a
vulnerability.

Expect an acknowledgement within a week.

## Threat model

fast-mcp-ssh hands an SSH connection to a large language model. Treat the model
as an untrusted, occasionally confused caller that is nonetheless allowed to run
commands you authorized it to run.

What it does defend against:

- Commands matched before anything is sent, with the `stdin` of those that
  start a shell. A deny pattern refuses outright. A confirm pattern asks the
  user through MCP elicitation, and a client that cannot ask is refused.
- A host key that changes. Keys are pinned on first use by default, with
  `strict` and per-host fingerprint modes.
- Copies of well-known credential files, on both sides, once every symlink on
  the way is followed. The files of the server itself (config, keys, audit log)
  never move.
- Writes on a host marked `read_only`, as far as a pattern can tell one.

What it does not defend against, by design:

- A determined model that wants to bypass a regex guard will succeed. Shell
  quoting, `$IFS`, base64, a script copied first and run next, or the input of
  `python3` all defeat pattern matching. What a script pipes into
  `fast-mcp-ssh exec` is not read either. Guards are a speed bump against
  accidents, not a security boundary against an adversary. The boundary is what
  the remote account may do.
- Anything the remote account can already do. Give the server an account scoped
  to what the model should be able to reach. `user@host` goes through `setpriv`
  or `su` when the config logs in as root, and through `sudo -n` otherwise, so
  `sudoers` decides what it opens.
- Other programs of the same user on your machine. They can read `hosts.toml`
  and the keys, and use the socket of `fast-mcp-ssh hub`, which only that user
  can open.

## Deliberate omissions

SSH agent forwarding is not supported and will not be added. Forwarding an agent
into a machine an LLM is driving lets anyone with root on that machine sign with
your key for the duration of the connection.

## Known advisories in the dependency tree

`cargo audit` findings that ship knowingly are listed in `deny.toml` with the
reason. Re-check them before each release.
