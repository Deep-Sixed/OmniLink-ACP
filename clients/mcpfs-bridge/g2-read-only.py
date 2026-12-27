#!/usr/bin/env python3
"""G2: read-only tools through mcpfs, the bridge and a local test gateway.

    python g2-read-only.py              the gate: exits 0 only if every check ran and passed
    python g2-read-only.py --self-test  breaks the gate in six ways; each must exit nonzero

Run it with a Python that has OmniLink installed from this checkout. mcpfs is the build
G1 passed, at ~/mcpfs-g1. Everything else is made for the run: a gateway on loopback with
its own database, two principals with new tokens, and one upstream whose tools only return
values (the upstream notes each call it receives, as evidence of what reached it). No credential, setting or address of a real gateway is read.
"""
import asyncio
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve()
BRIDGE = HERE.with_name("omnilink_bridge.py")
MCPFS = Path.home() / "mcpfs-g1/src/target/release/mcpfs-fusefs"
FAULTS = {  # a deliberate break, and the check that must notice it
    "grant": "1: reader's search finds exactly its granted tools",
    "output": "2: lookup: answer",
    "exit": "3: a tool error: nonzero exit",
    "reason": "3: arguments of the wrong type: audit",
    "process": "5: no process left",
    "abort": "ended early",
}
EXPECT = 88

UPSTREAM = '''
import json, sys
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.middleware import Middleware

class Trace(Middleware):
    """Notes each call that arrives. The tools themselves have no effect."""
    async def on_call_tool(self, context, call_next):
        with open(sys.argv[1], "a") as trace:
            trace.write(json.dumps([context.message.name, context.message.arguments]) + "\\n")
        return await call_next(context)

server = FastMCP("records", middleware=[Trace()])
READ_ONLY = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
RECORDS = {"alpha": "first record", "tricky": "it's \\"quoted\\" $(id) `id` \\\\ \\u00e9\\u2713\\nsecond line"}

@server.tool(annotations=READ_ONLY)
def lookup(key: str) -> str:
    "Read one record."
    if key not in RECORDS:
        raise ToolError(f"no record named {key}")
    return RECORDS[key]

@server.tool(annotations=READ_ONLY)
def total(values: list[int]) -> dict:
    "Add numbers."
    return {"total": sum(values), "count": len(values)}

@server.tool(annotations=READ_ONLY)
def echo(value: str) -> str:
    "Return the argument."
    return value

@server.tool(annotations=READ_ONLY)
def payroll(key: str) -> str:
    "Read a payroll record. Granted to nobody."
    return "PAYROLL-CANARY"

server.run(show_banner=False)
'''
ALL = {"lookup", "total", "echo", "payroll"}
GRANTS = {"reader": {"lookup", "total", "echo"}, "adder": {"total"}}
REFUSED = "Tool is not permitted"
INVALID = "INVALID_ARGUMENTS"               # the error code (docs/errors.md)
SCHEMA = "arguments do not match the capability schema"
TRICKY = "it's \"quoted\" $(id) `id` \\ \u00e9\u2713\nsecond line"

passed = failed = 0
fault = None


def check(name, good, seen=""):
    global passed, failed
    passed, failed = passed + bool(good), failed + (not good)
    print(("PASS " if good else "FAIL ") + name + ("" if good else f": {seen!r}"[:600]), flush=True)


def wait(ready, seconds):
    end = time.monotonic() + seconds
    while not (value := ready()) and time.monotonic() < end:
        time.sleep(0.1)
    return value


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def processes(work):
    """This run's processes, by inherited environment or command line."""
    found = {}
    for entry in Path("/proc").iterdir():
        if entry.name.isdigit() and int(entry.name) != os.getpid():
            try:
                command = (entry / "cmdline").read_bytes()
                if f"G2_RUN={work}".encode() in (entry / "environ").read_bytes().split(b"\0") or \
                        f"{work}/".encode() in command:
                    found[int(entry.name)] = command.replace(b"\0", b" ").decode(errors="replace")
            except OSError:
                pass
    return {pid: command for pid, command in found.items() if command}


def mounts(work):
    return [line.split()[4] for line in Path("/proc/self/mountinfo").read_text().splitlines()
            if f" {work}/" in line]


def listening(pid):
    """Addresses the process listens on, from its open sockets."""
    inodes = set()
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            target = os.readlink(fd)
        except FileNotFoundError:  # closed since it was listed
            continue
        if target.startswith("socket:["):
            inodes.add(target[8:-1])
    found = set()
    for table in filter(Path.exists, (Path("/proc/net/tcp"), Path("/proc/net/tcp6"))):  # tcp6: with IPv6 only
        for line in table.read_text().splitlines()[1:]:
            part = line.split()
            if part[3] == "0A" and part[9] in inodes:
                found.add(part[1].rsplit(":", 1)[0])
    return found


class Run:
    def __init__(self, work):
        self.work, self.tokens, self.children = work, {}, []
        self.env = {**{k: os.environ[k] for k in ("PATH", "HOME", "LANG") if k in os.environ},
                    "G2_RUN": str(work), "TMPDIR": str(work), "PYTHONDONTWRITEBYTECODE": "1"}

    def spawn(self, name, *command):
        with open(self.work / f"{name}.log", "wb") as log:
            child = subprocess.Popen([str(c) for c in command], env=self.env, stdout=log, stderr=log,
                                     stdin=subprocess.DEVNULL)
        self.children.append(child)
        return child

    def private(self, name, text):
        path = self.work / name
        path.touch(0o600)
        path.write_text(text)
        return path

    def tool(self, who, tool, **options):
        command = [str(self.work / who / "tools" / tool)]
        for key, value in options.items():
            command += [f"--{key}", value if isinstance(value, str) else json.dumps(value)]
        return subprocess.run(command, env=self.env, capture_output=True, text=True, timeout=30)

    def call(self, who, tool, /, **arguments):
        return self.tool(who, "omnilink_call", name=tool, arguments=arguments)

    def search(self, who, query=None):
        done = self.tool(who, "omnilink_search", **({"query": query} if query else {}), limit=25)
        names = {t["name"] for t in json.loads(done.stdout)["tools"]} if done.returncode == 0 else None
        return names, done


async def through_bridge(run, who, url, tool, arguments):
    """A call to the bridge itself, as a client that ignores mcpfs could make it."""
    from fastmcp import Client
    from fastmcp.client.transports import StdioTransport
    async with Client(StdioTransport(sys.executable, [str(BRIDGE), "serve", "--token-file", str(run.work / f"{who}.token"),
                                                      "--url", url], env=run.env, keep_alive=False)) as client:
        result = await client.call_tool(tool, arguments, raise_on_error=False)
        return result.is_error, "".join(getattr(c, "text", "") for c in result.content)


async def upstream_tools(path):
    from fastmcp import Client
    from fastmcp.client.transports import StdioTransport
    async with Client(StdioTransport(sys.executable, [str(path), "unused"], keep_alive=False)) as client:
        return await client.list_tools()


def gate(run):
    from omnilink.auth import hash_token, new_token
    work = run.work

    # 0. The set-up is what it claims to be.
    server = work / "upstream.py"
    server.write_text(UPSTREAM)
    tools = asyncio.run(upstream_tools(server))
    check("0: the upstream has exactly the four test tools", {t.name for t in tools} == ALL, tools)
    check("0: every one is declared read-only", all(t.annotations.read_only_hint for t in tools), tools)
    clients = []
    for who, granted in GRANTS.items():
        run.tokens[who] = new_token()
        allow = sorted(f"mcp:records/{name}" for name in granted)
        if fault == "grant" and who == "reader":
            allow.append("mcp:records/payroll")
        clients.append({"id": who, "token_sha256": hash_token(run.tokens[who]), "allow": allow, "profile": "search"})
    config = run.private("gateway.json", json.dumps({"clients": clients, "servers": [
        {"namespace": "records", "transport": "stdio", "sandbox": False, "command": sys.executable,
         "args": [str(server), str(work / "upstream.trace")]}]}))
    port, admin = free_port(), free_port()
    gateway = run.spawn("gateway", sys.executable, "-m", "omnilink.cli", "--config", config,
                        "--database", work / "gateway.db", "--port", port, "--admin-port", admin)

    def up():
        with socket.socket() as s:
            return gateway.poll() is not None or s.connect_ex(("127.0.0.1", port)) == 0
    check("0: the test gateway starts", wait(up, 30) and gateway.poll() is None, (work / "gateway.log").read_text()[-500:])
    addresses = listening(gateway.pid)
    check("0: it listens on loopback only", addresses == {"0100007F"}, addresses)
    daemons, url = {}, f"http://127.0.0.1:{port}/mcp"
    for who in GRANTS:
        (work / who).mkdir()
        token = run.private(f"{who}.token", run.tokens[who])
        daemons[who] = run.spawn(f"{who}-mount", MCPFS, "mount", "stdio://", work / who, "--", sys.executable,
                                 BRIDGE, "serve", "--token-file", token,
                                 "--url", url)
        check(f"0: {who}'s mount is up", wait(lambda: os.path.ismount(work / who), 20),
              (work / f"{who}-mount.log").read_text()[-500:])
        listed = {p.name for p in (work / who / "tools").iterdir()}
        check(f"0: {who}'s mount holds only OmniLink's two tools", listed == {"omnilink_search", "omnilink_call"}, listed)
    if fault == "abort":
        raise SystemExit(0)

    # 1. Search finds exactly the granted tools.
    for who, granted in GRANTS.items():
        names, done = run.search(who)
        check(f"1: {who}'s search finds exactly its granted tools", names == {f"records__{n}" for n in granted},
              (names, done.stderr))
    names, done = run.search("reader", "payroll")
    check("1: searching for the ungranted tool does not reveal it",
          names is not None and "records__payroll" not in names and "PAYROLL" not in done.stdout.upper(), done.stdout)

    # Each call below is judged by its answer, by its own audit records, and by what the
    # upstream received. The audit log and the upstream are separate witnesses.
    def audit(after=0):
        with sqlite3.connect(f"file:{work}/gateway.db?mode=ro", uri=True) as db:
            return [(number, kind, who, capability, outcome or json.loads(detail).get("status"),
                     json.loads(detail).get("operation"), json.loads(detail).get("reason"))
                    for number, kind, who, capability, outcome, detail in
                    db.execute("SELECT id, kind, principal_id, capability_id, outcome, detail FROM audit_events "
                               "WHERE id > ? AND kind LIKE 'invoke.%' ORDER BY id", (after,))]

    def received():
        trace = work / "upstream.trace"
        return [json.loads(line) for line in trace.read_text().splitlines()] if trace.exists() else []

    def expected(who, capability, ending):
        """The audit records a call must leave: these and no others."""
        ask = ("invoke.authorize", who, capability, "allow", "invoke.unary", "allowed")
        send = ("invoke.authorize", who, capability, "allow", "dispatch", "allowed")
        return {"completed": [ask, send, ("invoke.result", who, capability, "completed", None, None)],
                "failed": [ask, send, ("invoke.result", who, capability, "failed", None, None)],
                "schema": [ask, ("invoke.denied", who, capability, None, None, SCHEMA)],
                "grant": [("invoke.authorize", who, capability, "deny", "invoke.unary", "no capability grant")],
                # Audited by the gateway itself: it names the principal, but no capability, as there is none.
                "unresolved": [("invoke.denied", who, None, None, None, "unknown tool")]}[ending]

    def case(name, who, tool, arguments, ending, good, words="", call=run.call):
        capability = f"mcp:records/{tool.removeprefix('records__')}"
        last, before = max([row[0] for row in audit()], default=0), received()
        done = call(who, tool, **arguments)
        out = done.stdout + done.stderr
        if ending == "completed":
            check(f"{name}: exit 0", done.returncode == 0 and not done.stderr, (done.returncode, done.stderr))
        else:
            check(f"{name}: nonzero exit", done.returncode != 0, (done.returncode, out))
        check(f"{name}: answer", good(done.stdout) if good else words in out and "CANARY" not in out, out)
        rows, want = [row[1:] for row in audit(last)], expected(who, capability, ending)
        check(f"{name}: audit", rows == want, (rows, want))
        sent = [[tool.removeprefix("records__"), arguments]] if ending in ("completed", "failed") else []
        check(f"{name}: upstream received {len(sent)}", received()[len(before):] == sent, received()[len(before):])
        return out

    # 2. Granted tools return the right output, and exit 0.
    first = "wrong" if fault == "output" else "first record"
    case("2: lookup", "reader", "records__lookup", {"key": "alpha"}, "completed",
         lambda o: json.loads(o) == {"result": first})
    case("2: quotes, substitutions, Unicode and newlines coming back", "reader", "records__lookup", {"key": "tricky"},
         "completed", lambda o: json.loads(o) == {"result": TRICKY})
    case("2: and going in", "reader", "records__echo", {"value": TRICKY}, "completed",
         lambda o: json.loads(o) == {"result": TRICKY})
    case("2: a structured result", "reader", "records__total", {"values": [1, 2, 39]}, "completed",
         lambda o: json.loads(o) == {"total": 42, "count": 3})
    case("2: the other principal's granted tool", "adder", "records__total", {"values": [5]}, "completed",
         lambda o: json.loads(o) == {"total": 5, "count": 1})

    # 3. Tool errors, and arguments the granted tool's schema does not allow. OmniLink
    # authorizes the latter, then refuses them by schema before sending. The client is
    # told so only for a tool it may call: 4 has the same for one it may not.
    case("3: a tool error", "reader", "records__lookup", {"key": "alpha" if fault == "exit" else "missing"},
         "failed", None, "no record named missing")
    wrong = "grant" if fault == "reason" else "schema"
    case("3: arguments of the wrong type", "reader", "records__total", {"values": "not a list"}, wrong, None, INVALID)
    case("3: a missing argument", "reader", "records__total", {}, "schema", None, INVALID)
    case("3: an unknown argument", "reader", "records__total", {"values": [1], "extra": 1}, "schema", None, INVALID)
    case("3: valid arguments still work afterwards", "reader", "records__total", {"values": [1]}, "completed",
         lambda o: json.loads(o) == {"total": 1, "count": 1})

    # 4. Refused calls. A name that resolves to no capability leaves one denial, which names none.
    texts = {
        case("4: a tool granted to nobody", "reader", "records__payroll", {"key": "alpha"}, "grant", None, REFUSED),
        case("4: the same, with invalid arguments", "reader", "records__payroll", {"no": 1}, "grant", None, REFUSED),
        case("4: a tool granted only to the other principal", "adder", "records__lookup", {"key": "alpha"}, "grant",
             None, REFUSED),
        case("4: a tool that does not exist", "reader", "records__nothing", {}, "unresolved", None, REFUSED),
        case("4: the ungranted tool by its capability id", "reader", "mcp:records/payroll", {"key": "alpha"},
             "unresolved", None, REFUSED),
        case("4: the ungranted tool, called through the call tool twice", "reader", "omnilink_call",
             {"name": "records__payroll", "arguments": {"key": "alpha"}}, "unresolved", None, REFUSED)}
    check("4: refusals do not say whether the tool exists", len(texts) == 1, texts)
    check("4: the ungranted tool has no file on the mount", not (work / "reader/tools/records__payroll").exists())
    for name, tool, arguments in (
            ("by name", "records__payroll", {"key": "alpha"}),
            ("through the call tool", "omnilink_call", {"name": "records__payroll", "arguments": {"key": "alpha"}})):
        before = received()
        error, text = asyncio.run(through_bridge(run, "reader", url, tool, arguments))
        check(f"4: the ungranted tool {name}, on the bridge without mcpfs, is refused and not sent",
              error and REFUSED in text and "CANARY" not in text and received() == before, (error, text))
    check("4: the ungranted tool never reached the upstream", not any(t == "payroll" for t, _ in received()), received())
    rows = audit()
    sent = [row for row in rows if row[1] == "invoke.authorize" and row[5] == "dispatch"]
    check("4: as many calls received as sent and as recorded",
          len(received()) == len(sent) == len([row for row in rows if row[1] == "invoke.result"]) == 7,
          (received(), rows))

    # 5. No secret is exposed, and nothing stays behind.
    exposed = []
    for pid in processes(work):
        try:
            text = Path(f"/proc/{pid}/environ").read_bytes() + Path(f"/proc/{pid}/cmdline").read_bytes()
        except OSError:
            continue
        exposed += [pid for token in run.tokens.values() if token.encode() in text]
    logs = "".join(p.read_text(errors="replace") for p in work.glob("*.log"))
    check("5: no token in any environment, argument or log",
          not exposed and not any(t in logs for t in run.tokens.values()), exposed)
    check("5: control, the process check sees this run", len(processes(work)) >= 5, len(processes(work)))
    for who, daemon in daemons.items():
        subprocess.run(["fusermount3", "-u", work / who], check=False)
        check(f"5: {who}'s mcpfs exits 0 after unmounting", wait(lambda: daemon.poll() is not None, 10)
              and daemon.returncode == 0, daemon.returncode)
    gateway.send_signal(signal.SIGTERM)
    check("5: the gateway stops cleanly", wait(lambda: gateway.poll() is not None, 20) and gateway.returncode in (0, -15),
          gateway.returncode)
    if fault == "process":
        subprocess.Popen(["sleep", "60"], env=run.env, start_new_session=True)
        wait(lambda: processes(work), 5)         # its environment reads as empty for a moment after the start
    check("5: no process left", wait(lambda: not processes(work), 5), processes(work))
    check("5: no mount left", not mounts(work), mounts(work))


def main():
    global fault, failed
    fault = os.environ.pop("G2_FAULT", None)
    print(f"G2 harness, sha256 {hashlib.sha256(HERE.read_bytes()).hexdigest()}")
    print(f"{time.strftime('%FT%TZ', time.gmtime())}, uid {os.getuid()}, {os.uname().release}, Python {sys.version.split()[0]}")
    print(f"mcpfs-fusefs sha256 {hashlib.sha256(MCPFS.read_bytes()).hexdigest()}")
    work, finished = Path(tempfile.mkdtemp(prefix="mcpfs-g2.")), False
    run = Run(work)
    try:
        gate(run)
        finished = True
    except BaseException as error:  # report whatever happened, clean up, and fail
        check("ended early", False, repr(error))
    finally:
        for mount in mounts(work):
            if mount.startswith(f"{work}/"):
                subprocess.run(["fusermount3", "-uz", mount], check=False)
        for pid in processes(work):
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        for child in run.children:
            child.wait()
        if failed:
            for log in sorted(work.glob("*.log")):
                print(f"--- {log.name}\n{log.read_text(errors='replace')[-600:]}")
        shutil.rmtree(work)
    if finished and not failed:
        check("5: every check ran", passed == EXPECT, f"{passed} of {EXPECT}")
    print(f"{passed} passed, {failed} failed")
    print("G2 FAIL" if failed or not finished else "G2 PASS")
    return 1 if failed or not finished else 0


def self_test():
    running = {name: subprocess.Popen([sys.executable, HERE], env={**os.environ, "G2_FAULT": name}, text=True,
                                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT) for name in FAULTS}
    bad = 0
    for name, child in running.items():
        out = child.communicate(timeout=120)[0]
        good = child.returncode == 1 and f"FAIL {FAULTS[name]}: " in out and "G2 FAIL" in out
        print(f"{'PASS' if good else 'FAIL'} {name}: exit {child.returncode}, expected FAIL {FAULTS[name]}")
        if not good:
            bad = 1
            print(re.sub(r"(?m)^PASS.*\n", "", out)[-1500:])
    print("SELF-TEST FAIL" if bad else "SELF-TEST PASS")
    return bad


if __name__ == "__main__":
    sys.exit(self_test() if sys.argv[1:] == ["--self-test"] else main())
