"""Drives the program against a real host, as an MCP client and as a script do.

    python scripts/smoke.py --host target

The host can run Linux, macOS or Windows. All that is written there goes to one
folder, removed at the end. `cargo test` covers more, against an sshd of its
own; this is for what only a real host shows.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "benchmark"))
from client import McpStdio  # noqa: E402

EXE = ".exe" if sys.platform == "win32" else ""
STATELESS = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientInfo": {"name": "smoke", "version": "1"},
    "io.modelcontextprotocol/clientCapabilities": {"elicitation": {"form": {}}},
}


class Smoke:
    def __init__(self, cmd: list[str], host: str):
        self.cmd = cmd
        self.host = host
        self.failed = 0
        self.mcp = McpStdio(cmd)
        self.mcp.initialize("smoke")
        self.windows = "Windows" in self.run("ver || uname -s")

    def check(self, what: str, ok: bool, got: object = "") -> None:
        self.failed += not ok
        shown = repr(got)
        print(f"[{'PASS' if ok else 'FAIL'}] {what}" + ("" if ok else f": {shown[:600]}"))

    def tool(self, name: str, **args) -> str:
        return self.mcp.call(name, args, timeout_s=90).text

    def run(self, cmd: str, **args) -> str:
        return self.tool("exec", host=self.host, cmd=cmd, **args)

    def commands(self) -> None:
        text = self.run("echo one")
        self.check("a command answers with its output", text == "one", text)
        text = self.run("exit 3")
        self.check("an exit code is told", text == "[exit 3]", text)
        if self.windows:
            script = "$a = 'é \"quoted\"'\nforeach ($i in 1..2) { \"$i $a\" }"
        else:
            script = "a='é \"quoted\"'\nfor i in 1 2; do\n  echo \"$i $a\"\ndone"
        text = self.run(script)
        self.check("a script needs no escaping", text == '1 é "quoted"\n2 é "quoted"', text)
        text = self.run(script + "\nexit 4")
        self.check("and gives its exit code", text.endswith("\n[exit 4]"), text)

        start = time.perf_counter()
        wait = "ping -n 2 127.0.0.1 > nul" if self.windows else "sleep 1"
        args = {"host": self.host, "cmd": wait}
        ids = [
            self.mcp.send("tools/call", {"name": "exec", "arguments": args}) for _ in range(16)
        ]
        for rid in ids:
            self.mcp.recv(rid)
        took = time.perf_counter() - start
        self.check(f"16 commands of a second take {took:.1f} s", took < 6)

    def files(self, local: Path) -> None:
        there = f"fast-mcp-ssh-smoke-{uuid.uuid4().hex[:8]}"
        (local / "app" / "sub").mkdir(parents=True)
        (local / "app" / "a b.txt").write_bytes("é\r\n$x\n".encode())
        (local / "app" / "sub" / "data").write_bytes(bytes(range(256)) * 20_000)
        listing = "dir /b" if self.windows else "ls"
        put = {str(local / "app"): f"{there}/app"}
        back = local / "back"
        try:
            text = self.run(
                listing, cwd="~", put=put, get={f"{there}/app": str(back)}
            )
            self.check("files go and come back", "[sent 2 files" in text and "[got 2 files" in text, text)
            same = all(
                (back / name).read_bytes() == (local / "app" / name).read_bytes()
                for name in ("a b.txt", "sub/data")
            )
            self.check("byte for byte", same)
            text = self.run(listing, put=put, cwd="~")
            self.check("what is there is not sent again", "2 unchanged" in text, text)
            text = self.tool("exec", host=self.host, cwd="~", get={f"{there}/app/a b.txt": ""})
            self.check("a file can be shown", text == "é\r\n$x" or text == "é\n$x", text)
        finally:
            gone = f"rmdir /s /q {there}" if self.windows else f"rm -r {there}"
            text = self.run(gone, cwd="~")
            self.check("the folder is removed", text == "[exit 0]", text)

    def jobs(self) -> None:
        if self.windows:
            slow, endless = "echo a& ping -n 4 127.0.0.1 > nul& echo b", "ping -n 600 127.0.0.1"
        else:
            slow, endless = "echo a; sleep 3; echo b", "sleep 600"
        text = self.run(slow, timeout=1)
        found = re.search(r'job \{"id":"(\w+)"\}', text)
        self.check("a long command becomes a job", text.startswith("a\n") and found is not None, text)
        if found:
            text = self.tool("job", id=found[1])
            self.check("its end is waited for", text == "b", text)
        text = self.run(endless, background=True)
        found = re.search(r'job \{"id":"(\w+)"\}', text)
        if found:
            start = time.perf_counter()
            text = self.tool("job", id=found[1], kill=True)
            took = time.perf_counter() - start
            self.check(f"a job is stopped, in {took:.1f} s", "still runs" not in text, text)
            count = 'tasklist | find /c "PING.EXE"' if self.windows else "pgrep -fxc 'sleep 600'"
            print(f"       left on the host: {self.run(count)!r} ({text!r})")
        else:
            self.check("a job starts in the background", False, text)

    def guards(self) -> None:
        text = self.run("false && rm -rf /etc")
        self.check("a guard speaks first", text.startswith("blocked by guard"), text)
        # Matches the default `reboot` pattern and does nothing.
        call = {
            "name": "exec",
            "arguments": {"host": self.host, "cmd": f"echo reboot-{uuid.uuid4().hex[:6]}"},
            "_meta": STATELESS,
        }
        mcp = McpStdio(self.cmd)
        reply = mcp.recv(mcp.send("tools/call", call))
        asked = reply.get("result", {}).get("inputRequests")
        if asked:
            answer = {key: {"action": "accept", "content": {"answer": "yes"}} for key in asked}
            reply = mcp.recv(mcp.send("tools/call", {**call, "inputResponses": answer}))
        blocks = reply.get("result", {}).get("content") or [{}]
        ran = blocks[0].get("text", "").startswith("reboot-")
        if ran and not asked:
            print("[SKIP] the user is asked: this config confirms nothing")
        else:
            self.check("the user is asked, then it runs", ran, reply)
        mcp.close()

    def scripts(self) -> None:
        cat = "more" if self.windows else "cat"
        done = subprocess.run(
            [*self.cmd, "exec", self.host, cat], input=b"through\n", capture_output=True, timeout=60
        )
        out = done.stdout.strip()
        self.check("a script gets stdin and stdout", out == b"through" and not done.stderr, done)
        done = subprocess.run([*self.cmd, "exec", self.host, "exit 5"], timeout=60)
        self.check("and the exit code", done.returncode == 5, done.returncode)

    def leave(self) -> None:
        start = time.perf_counter()
        self.mcp.close()
        took = time.perf_counter() - start
        self.check(f"it ends in {took * 1000:.0f} ms", took < 1)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="target", help="alias in hosts.toml")
    parser.add_argument("--config", help="hosts.toml to use instead of the usual one")
    parser.add_argument("--bin", default=str(ROOT / "target" / "release" / f"fast-mcp-ssh{EXE}"))
    args = parser.parse_args()
    cmd = [args.bin] + (["--config", args.config] if args.config else [])
    smoke = Smoke(cmd, args.host)
    smoke.commands()
    with tempfile.TemporaryDirectory() as local:
        smoke.files(Path(local))
    smoke.jobs()
    smoke.guards()
    smoke.scripts()
    smoke.leave()
    print(f"{smoke.failed} failed" if smoke.failed else "all passed")
    return 1 if smoke.failed else 0


if __name__ == "__main__":
    sys.exit(main())
