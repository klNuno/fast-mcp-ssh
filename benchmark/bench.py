"""Benchmark fast-mcp-ssh against other stdio SSH MCP servers, or against an older version.

The servers are described in a JSON file, so that no host, key path or binary
location ends up in the repo:

    [
      {"name": "fast-mcp-ssh", "adapter": "fast", "target": "target",
       "cmd": ["fast-mcp-ssh", "--config", "/path/to/bench-hosts.toml"]},
      {"name": "0.5.2", "adapter": "fast-0.5", "target": "target",
       "cmd": ["/path/to/0.5.2/fast-mcp-ssh", "--config", "/path/to/bench-hosts.toml"]},
      {"name": "mcp-ssh-manager", "adapter": "mgr", "target": "target",
       "cmd": ["node", "/path/to/mcp-ssh-manager/src/index.js"],
       "env": {"SSH_ENV_PATH": "/path/to/mgr.env"}},
      {"name": "ssh-mcp-server", "adapter": "fangjunjie", "target": "",
       "cmd": ["node", "/path/to/build/index.js", "--host", "10.0.0.1", "..."]}
    ]

`adapter` says which tools of a server do the work: see ADAPTERS.

    python bench.py --servers servers.json --iterations 30 --output results/v1.2.3

The servers take turns, each iteration starting with another one, so that they
all get the same share of what else the machines are doing. Sizes are in tokens
when `tiktoken` is installed, in characters otherwise.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import statistics
import sys
import tempfile
import time
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).parent))
from client import McpStdio

try:
    import tiktoken

    UNIT = "tokens"
    _encoding = tiktoken.get_encoding("o200k_base")
    size = lambda text: len(_encoding.encode(text, disallowed_special=()))  # noqa: E731
except ImportError:
    UNIT = "characters"
    size = len

Call = tuple[str, dict]
BURST = 16
END = "__EOF_BENCH__"


@dataclass
class Adapter:
    """How a server runs a command, writes a file, reads one, and does all three."""

    run: Callable[[str, str], Call]
    write: Callable[[str, str, str], Call]
    read: Callable[[str, str], Call]
    # host, local script, remote script, command, remote result, local result
    round_trip: Callable[[str, str, str, str, str, str], list[Call]]


def mgr(host: str, cmd: str) -> Call:
    return "ssh_execute", {"server": host, "command": cmd, "timeout": 10_000}


def fangjunjie(_: str, cmd: str) -> Call:
    return "execute-command", {"cmdString": cmd, "timeout": 10_000}


def heredoc(run: Callable[[str, str], Call]) -> Callable[[str, str, str], Call]:
    return lambda host, path, text: run(host, f"cat > {path} <<'{END}'\n{text}\n{END}")


ADAPTERS = {
    "fast": Adapter(
        run=lambda host, cmd: ("exec", {"host": host, "cmd": cmd}),
        write=lambda host, path, text: (
            "exec",
            {"host": host, "cmd": f"cat > {path}", "stdin": text},
        ),
        read=lambda host, path: ("exec", {"host": host, "cmd": f"cat {path}"}),
        round_trip=lambda host, script, there, cmd, result, back: [
            ("exec", {"host": host, "cmd": cmd, "put": {script: there}, "get": {result: back}})
        ],
    ),
    "fast-0.5": Adapter(
        run=lambda host, cmd: ("exec", {"host": host, "cmd": cmd}),
        write=lambda host, path, text: ("wr", {"host": host, "remote": path, "content": text}),
        read=lambda host, path: ("dn", {"host": host, "remote": path}),
        round_trip=lambda host, script, there, cmd, result, back: [
            ("up", {"host": host, "local": script, "remote": there}),
            ("exec", {"host": host, "cmd": cmd}),
            ("dn", {"host": host, "remote": result, "local": back}),
        ],
    ),
    "mgr": Adapter(
        run=mgr,
        write=heredoc(mgr),
        read=lambda host, path: mgr(host, f"cat {path}"),
        round_trip=lambda host, script, there, cmd, result, back: [
            ("ssh_upload", {"server": host, "localPath": script, "remotePath": there}),
            mgr(host, cmd),
            ("ssh_download", {"server": host, "remotePath": result, "localPath": back}),
        ],
    ),
    "fangjunjie": Adapter(
        run=fangjunjie,
        write=heredoc(fangjunjie),
        read=lambda host, path: fangjunjie(host, f"cat {path}"),
        round_trip=lambda host, script, there, cmd, result, back: [
            ("upload", {"localPath": script, "remotePath": there}),
            fangjunjie(host, cmd),
            ("download", {"remotePath": result, "localPath": back}),
        ],
    ),
}

COMMANDS = {
    "echo": "echo ok",
    "uname": "uname -a; whoami; pwd",
    "seq": "seq 1 5000",
    "ls": "ls -la /etc | head -100",
    "missing": "ls /nonexistent",
}
LABELS = {
    "start": "start, to the first answer",
    "first": "first call, login included",
    "echo": "`echo ok`",
    "uname": "`uname -a; whoami; pwd`",
    "seq": "`seq 1 5000`",
    "ls": "`ls -la /etc \\| head -100`",
    "missing": "`ls /nonexistent`",
    "write": "write a 1 KB file",
    "read": "read a 1 KB file",
    "round trip": "send a script, run it, fetch its result",
    "burst": f"{BURST} calls at once",
    "exit": "end, once its client has left",
}


class Server:
    def __init__(self, entry: dict, scratch: Path):
        self.name = entry["name"]
        self.cmd = entry["cmd"]
        self.env = entry.get("env")
        self.adapter = ADAPTERS[entry["adapter"]]
        self.host = entry.get("target", "")
        safe = "".join(c if c.isalnum() else "-" for c in self.name)
        self.remote = f"/tmp/bench-{safe}"
        self.back = scratch / f"{safe}.back"
        self.script = scratch / f"{safe}.sh"
        self.mcp: McpStdio | None = None

    def start(self) -> dict:
        self.mcp = McpStdio(self.cmd, env=self.env)
        return self.mcp.initialize(client_name="bench")

    def scenario(self, name: str, turn: int) -> list[Call]:
        do = self.adapter
        if name in COMMANDS:
            return [do.run(self.host, COMMANDS[name])]
        if name == "write":
            return [do.write(self.host, f"{self.remote}.txt", "x" * 1023 + "\n")]
        if name == "read":
            return [do.read(self.host, f"{self.remote}.txt")]
        if name == "burst":
            return [do.run(self.host, f"echo {i}") for i in range(BURST)]
        # The script changes each time, as one that is being worked on does.
        self.script.write_text(f"echo turn {turn}\n" + "# filler\n" * 100, newline="\n")
        self.back.unlink(missing_ok=True)
        there, result = f"{self.remote}.sh", f"{self.remote}.out"
        return do.round_trip(
            self.host, str(self.script), there, f"sh {there} > {result}", result, str(self.back)
        )

    def play(self, name: str, turn: int) -> dict:
        assert self.mcp is not None
        calls = self.scenario(name, turn)
        start = time.perf_counter()
        if name == "burst":
            ids = [
                self.mcp.send("tools/call", {"name": tool, "arguments": args})
                for tool, args in calls
            ]
            done = [self.mcp.answer(i) for i in ids]
        else:
            done = [self.mcp.call(tool, args) for tool, args in calls]
        ms = (time.perf_counter() - start) * 1000
        error = next((d.text or "failed" for d in done if d.failed and name != "missing"), "")
        if name == "round trip" and not error:
            text = self.back.read_text() if self.back.exists() else ""
            error = "" if text == f"turn {turn}\n" else f"brought back {text!r}"
        if name == "burst" and not error:
            wrong = [i for i, d in enumerate(done) if str(i) not in d.text]
            error = f"wrong answers: {wrong}" if wrong else ""
        return {
            "ms": ms,
            "calls": len(calls),
            "sent": sum(size(json.dumps(args, ensure_ascii=False)) for _, args in calls),
            "got": sum(size(d.text) for d in done),
            "error": error,
        }

    def used(self) -> tuple[float, float] | None:
        """Peak memory in MB and CPU time in ms, where /proc says them."""
        assert self.mcp is not None
        proc = Path(f"/proc/{self.mcp.proc.pid}")
        try:
            status = (proc / "status").read_text().splitlines()
            ticks = (proc / "stat").read_text().rsplit(")", 1)[1].split()
        except OSError:
            return None
        peak = next((line for line in status if line.startswith("VmHWM")), None)
        if peak is None:  # it has died
            return None
        cpu = (int(ticks[11]) + int(ticks[12])) / os.sysconf("SC_CLK_TCK") * 1000
        return int(peak.split()[1]) / 1024, cpu


def cold(server: Server, turn: int) -> dict[str, dict]:
    """One short session: start, a first call, end."""
    begin = time.perf_counter()
    server.start()
    started = time.perf_counter()
    first = server.play("echo", turn)
    assert server.mcp is not None
    left = time.perf_counter()
    server.mcp.close()
    return {
        "start": {"ms": (started - begin) * 1000},
        "first": {"ms": first["ms"], "error": first["error"]},
        "exit": {"ms": (time.perf_counter() - left) * 1000},
    }


def surface(server: Server) -> tuple[int, int]:
    """Tools, and the size of what each session reads about them before any work."""
    about = server.start().get("instructions") or ""
    assert server.mcp is not None
    tools = server.mcp.recv(server.mcp.send("tools/list", {}))["result"]["tools"]
    server.mcp.close()
    return len(tools), size(about + json.dumps(tools, separators=(",", ":"), ensure_ascii=False))


def table(head: str, names: list[str], rows: list[tuple[str, list[str]]]) -> list[str]:
    lines = [f"| {head} | " + " | ".join(names) + " |", "|---|" + "---:|" * len(names)]
    return lines + [f"| {label} | " + " | ".join(cells) + " |" for label, cells in rows] + [""]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--servers", type=Path, required=True, help="JSON file of the servers")
    parser.add_argument("--iterations", type=int, default=30)
    parser.add_argument("--sessions", type=int, default=10, help="short sessions for the cold rows")
    parser.add_argument("--output", type=Path, default=Path("results"))
    parser.add_argument("--label", default="", help="the machines, as the summary should name them")
    args = parser.parse_args()

    scratch = tempfile.TemporaryDirectory()
    entries = json.loads(args.servers.read_text(encoding="utf-8"))
    servers = [Server(entry, Path(scratch.name)) for entry in entries]
    names = [s.name for s in servers]
    runs: list[dict] = []
    seen: dict[tuple[str, str], list[dict]] = defaultdict(list)

    def keep(server: Server, scenario: str, turn: int, result: dict) -> None:
        row = {"server": server.name, "scenario": scenario, "iter": turn, **result}
        runs.append(row)
        seen[server.name, scenario].append(row)

    def in_turn(turn: int) -> list[Server]:
        shift = turn % len(servers)
        return servers[shift:] + servers[:shift]

    surfaces = {s.name: surface(s) for s in servers}
    for turn in range(args.sessions):
        for server in in_turn(turn):
            for scenario, result in cold(server, turn).items():
                keep(server, scenario, turn, result)
    for server in servers:
        server.start()
        server.play("echo", 0)
    scenarios = [name for name in LABELS if name not in ("start", "first", "exit")]
    for turn in range(args.iterations):
        for scenario in scenarios:
            for server in in_turn(turn):
                try:
                    keep(server, scenario, turn, server.play(scenario, turn))
                except Exception as e:  # noqa: BLE001 - one server failing leaves the others
                    keep(server, scenario, turn, {"ms": -1, "error": repr(e)})
    used = {s.name: s.used() for s in servers}
    calls = {n: 1 + sum(r.get("calls", 0) for r in runs if r["server"] == n) for n in names}
    for server in servers:
        assert server.mcp is not None
        server.mcp.close()

    def cell(name: str, scenario: str, key: str) -> str:
        good = sorted(r[key] for r in seen[name, scenario] if not r.get("error"))
        if not good:
            return "failed"
        shown = f"{statistics.median(good):.1f}" if key == "ms" else f"{good[len(good) // 2]}"
        if key == "ms":
            shown += f" ({good[min(len(good) - 1, int(len(good) * 0.95))]:.1f})"
        bad = len(seen[name, scenario]) - len(good)
        return shown + (f", {bad} failed" if bad else "")

    out = ["# Benchmark", ""]
    out += [f"{args.iterations} iterations, {args.sessions} short sessions. {args.label}".strip(), ""]
    out += ["## Time, median ms (95th percentile)", ""]
    out += table("", names, [(LABELS[s], [cell(n, s, "ms") for n in names]) for s in LABELS])
    if all(used.values()):
        out += [f"## Cost of that run for the server, {max(calls.values())} calls at most", ""]
        out += table(
            "",
            names,
            [
                ("peak memory, MB", [f"{used[n][0]:.0f}" for n in names]),
                ("CPU per call, ms", [f"{used[n][1] / calls[n]:.2f}" for n in names]),
            ],
        )
    out += [f"## Size, {UNIT}", ""]
    rows = [
        ("tools", [str(surfaces[n][0]) for n in names]),
        ("their description, read by each session", [str(surfaces[n][1]) for n in names]),
    ]
    for s in scenarios:
        rows.append((LABELS[s] + ", sent", [cell(n, s, "sent") for n in names]))
        rows.append((LABELS[s] + ", received", [cell(n, s, "got") for n in names]))
    out += table("", names, rows)
    text = "\n".join(out)

    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "summary.md").write_text(text, encoding="utf-8", newline="\n")
    with (args.output / "runs.csv").open("w", newline="", encoding="utf-8") as f:
        fields = ["server", "scenario", "iter", "ms", "calls", "sent", "got", "error"]
        writer = csv.DictWriter(f, fields, restval="", lineterminator="\n")
        writer.writeheader()
        writer.writerows({**r, "ms": f"{r['ms']:.2f}"} for r in runs)
    print(text)
    scratch.cleanup()


if __name__ == "__main__":
    main()
