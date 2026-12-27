#!/usr/bin/env python3
"""G8: every call has an authorization and one outcome in OmniLink's audit log, under its principal.

    python g8-audit.py              the gate: exits 0 only if every check ran and passed
    python g8-audit.py --self-test  breaks the gate in ten ways; each must be noticed

Set-up as for G2 to G6, whose helpers and patched mcpfs this uses. OmniLink must record the
outcome of cancelled calls, and calls that name no tool (OmniLink-ACP pull requests 13 and 14).
Two principals, one with a static token and one signed in with OAuth, have three mounts each.
Every call has a tool of its own, so that its audit records are found by the tool, whatever
principal they name. What ran is known from the upstream's notes.
"""
import concurrent.futures
import contextlib
import hashlib
import importlib.util
import json
import os
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve()
spec = importlib.util.spec_from_file_location("g5", HERE.with_name("g5-restart.py"))
g5 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g5)
g4, g3, g2, bridge = g5.g4, g5.g3, g5.g2, g5.bridge
check, wait = g2.check, g2.wait

MCPFS = g3.PATCHED
WHO = ("static", "signed")
LIMIT = 20          # seconds mcpfs waits for a call: longer than the gateway takes to be back, so a replay would show
LONG = 30           # a call that is always interrupted, if anything interrupts it
RACES = 16          # calls interrupted around their end, and as many around their start, for each principal
STOPPED = 4         # calls under way when the gateway stops, for each principal
SENT, ASKED = ("invoke.authorize", "allow", "dispatch"), ("invoke.authorize", "allow", "invoke.unary")
FAULTS = {          # a deliberate break, and the check that must notice it
    "silent": "1: static: a name that is no tool: refused, with one record of it",
    "owner": "1: static: a call that succeeds: completed",
    "lost": "2: static: the time limit: uncertain, and ran once",
    "invented": "2: static: Ctrl-C: uncertain, and ran once",
    "twice": "2: static: mcpfs is killed: one result, true to what ran",
    "races": "3: each that was sent has one result, and each that was not has none that says it ran",
    "stop": "4: SIGTERM: each call under way is recorded uncertain, once",
    "replay": "4: SIGKILL: each ran once",
    "process": "6: no process left",
    "abort": "ended early",
}
EXPECT = 54

UPSTREAM = '''
import asyncio, json, os, sys, time
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError

server = FastMCP("notes")

def note(event, name):
    with open(sys.argv[1], "a") as trace:
        trace.write(json.dumps([time.time(), event, name]) + "\\n")

def add(name):
    async def tool(seconds: float = 0, how: str = "") -> str:
        "Wait, then return the tool's name."
        note("start", name)
        try:
            await asyncio.sleep(seconds)
        except asyncio.CancelledError:
            note("cancelled", name)
            raise
        if how == "die":
            os._exit(1)
        note("done", name)
        if how == "fail":
            raise ToolError("it failed, as asked")
        return name
    server.tool(tool, name=name, annotations={"readOnlyHint": True, "destructiveHint": False,
                                              "idempotentHint": True, "openWorldHint": False})

for name in json.load(open(sys.argv[2])):
    add(name)
server.run(show_banner=False)
'''

# OmniLink with one part of its bookkeeping broken, for the self-test.
BROKEN = '''
import sys
from omnilink.core.adapter import Status
from omnilink.core.dispatch import Dispatcher, Result
from omnilink.front import CoreProvider
record, audit = Dispatcher.record, Dispatcher.audit
fault = sys.argv.pop(1)

def lost(self, prepared, result):
    if result.status == Status.UNCERTAIN:
        self._open.pop(id(prepared), None)
    record(self, prepared, result)

def invented(self, prepared, result):
    record(self, prepared, Result(Status.COMPLETED) if result.status == Status.UNCERTAIN else result)

def twice(self, prepared, result):
    record(self, prepared, result)
    self._open[id(prepared)] = (prepared, None)
    record(self, prepared, result)

def owner(self, kind, upstream, principal, *rest, **detail):
    audit(self, kind, upstream, "signed" if kind == "invoke.result" else principal, *rest, **detail)

async def stop(self, timeout):
    self._open.clear()

if fault in ("lost", "races"):
    Dispatcher.record = lost
elif fault in ("invented", "twice"):
    Dispatcher.record = globals()[fault]
elif fault == "owner":
    Dispatcher.audit = owner
elif fault == "silent":
    CoreProvider.refused = lambda *_: None
elif fault == "stop":
    Dispatcher.stop = stop
from omnilink.cli import main
sys.exit(main())
'''


def gate(run, fault):
    from omnilink.auth import hash_token, new_token
    from omnilink.core.logins import totp, totp_step
    work, browser = run.work, g4.Browser()

    def part_done(number):
        if FAULTS.get(fault, "").startswith(f"{number}: ") or (fault == "abort" and number == 1):
            raise SystemExit(0)
    needed = "0" if fault in (None, "abort") else FAULTS[fault][0]      # a broken run goes straight to the part that must notice

    # 0. Set-up. One tool for each call.
    single = ["good", "error", "schema", "dies", "limit", "ctrl_c", "sigkill", "kill_mcpfs", "kill_bridge", "back", "again", "warm_term", "warm_kill"]
    kinds = [*single, *(f"{kind}{n}" for kind, count in (("late", RACES), ("early", RACES), ("term", STOPPED), ("kill", STOPPED))
                        for n in range(count))]
    tools = {who: [f"{who}_{kind}" for kind in kinds] for who in WHO}
    (work / "upstream.py").write_text(UPSTREAM)
    (work / "tools.json").write_text(json.dumps([*tools["static"], *tools["signed"], *(f"{who}_secret" for who in WHO)]))
    (work / "broken.py").write_text(BROKEN)
    trace, database, static, other = work / "upstream.trace", work / "gateway.db", new_token(), new_token()
    config = run.private("gateway.json", json.dumps({
        "clients": [{"id": who, "token_sha256": hash_token(token), "allow": [f"mcp:notes/{tool}" for tool in tools[who]],
                     "profile": "search"} for who, token in (("static", static), ("signed", other))],
        "servers": [{"namespace": "notes", "transport": "stdio", "sandbox": False, "command": sys.executable,
                     "args": [str(work / "upstream.py"), str(trace), str(work / "tools.json")]}]}))

    def admin(*command, given=None):
        return subprocess.run([sys.executable, "-m", "omnilink.admin", "--database", database, *command], env=run.env,
                              input=given, capture_output=True, text=True, timeout=30, check=True).stdout
    admin("create-admin", "root", "--role", "admin")
    secret = re.search(r"\b[A-Z2-7]{32}\b", admin("set-admin-login", "root", "--passphrase-stdin", given=g4.PASSPHRASE + "\n"))[0]
    port, admin_port, oauth = g2.free_port(), g2.free_port(), g2.free_port()
    gateways = []
    program = [work / "broken.py", fault] if fault in ("silent", "owner", "lost", "invented", "twice", "races", "stop") else \
        ["-m", "omnilink.cli"]

    def answers():
        def one(number):
            with g2.socket.socket() as s:
                return s.connect_ex(("127.0.0.1", number)) == 0
        return [one(port), one(oauth)]

    def start():
        gateway = run.spawn(f"gateway-{len(gateways)}", sys.executable, *program, "--config", config, "--database",
                            database, "--port", port, "--admin-port", admin_port, "--oauth-port", oauth)
        gateways.append(gateway)
        return wait(lambda: gateway.poll() is not None or all(answers()), 30) and gateway.poll() is None
    check("0: the test gateway starts", start(), (work / "gateway-0.log").read_text()[-500:])
    check("0: it listens on loopback only", g2.listening(gateways[0].pid) == {"0100007F"}, g2.listening(gateways[0].pid))

    def sign_in(path):
        login = subprocess.Popen([sys.executable, g2.BRIDGE, "login", f"http://127.0.0.1:{oauth}/mcp", "--credentials", path,
                                  "--paste"], env=run.env, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT)
        run.children.append(login)
        while not (line := login.stdout.readline()).startswith("http"):
            if not line:
                return False
        _, consent, _ = browser.open(line.strip())
        _, _, page = browser.open(consent)
        form = {name: g4.hidden(page, name) for name in ("request", "form_token")}
        _, _, page = browser.open(consent.split("?")[0], {**form, "action": "approve", "admin": "root",
                                                         "passphrase": g4.PASSPHRASE, "totp": totp(secret, totp_step())})
        form = {name: g4.hidden(page, name) for name in ("request", "form_token", "signed_in")}
        _, end, _ = browser.open(consent.split("?")[0], {**form, "action": "approve", "principal": "signed"})
        return "Signed in" in login.communicate(end + "\n", timeout=30)[0]
    credentials = work / "signed.json"
    check("0: the OAuth sign-in succeeds", sign_in(credentials))
    script = g2.BRIDGE
    if fault == "replay":
        script = work / "broken-bridge.py"
        script.write_text(g5.broken("replay"))
    token, daemons = run.private("static.token", static), {}
    run.env[g3.SETTING] = str(LIMIT)
    for who, access in (("static", ["--token-file", token, "--url", f"http://127.0.0.1:{port}/mcp"]),
                        ("signed", ["--credentials", credentials])):
        for name in (who, f"{who}-1", f"{who}-2"):
            (work / name).mkdir()
            daemons[name] = run.spawn(f"{name}-mount", MCPFS, "mount", "stdio://", work / name, "--", sys.executable, script,
                                      "serve", *access)
    check("0: the six mounts are up", wait(lambda: all(os.path.ismount(work / name) for name in daemons), 30),
          [name for name in daemons if not os.path.ismount(work / name)])

    def ran(tool):
        """What the upstream noted of a tool, in order."""
        rows = [json.loads(line) for line in trace.read_text().splitlines()] if trace.exists() else []
        return [event for _, event, name in rows if name == tool]

    def audited(tool, who=None):
        """The records of a call: of its tool, or, for a name that is no tool, with that name."""
        with contextlib.closing(sqlite3.connect(f"file:{database}?mode=ro", uri=True)) as db:
            return [(kind, principal, outcome, json.loads(detail)) for kind, principal, outcome, detail in db.execute(
                "SELECT kind, principal_id, outcome, detail FROM audit_events WHERE kind LIKE 'invoke.%' AND "
                "(capability_id = ? OR json_extract(detail, '$.target') = ?) ORDER BY id", (f"mcp:notes/{tool}", f"notes__{tool}"))]

    class Seen:
        """A call's records: under one principal and one request, authorized before any outcome."""
        def __init__(self, who, tool):
            rows = audited(tool)
            steps = [(kind, outcome, detail.get("operation")) for kind, _, outcome, detail in rows if kind == "invoke.authorize"]
            self.rows = [(kind, principal, outcome, detail.get("operation"), detail.get("status"), detail.get("reason"))
                         for kind, principal, outcome, detail in rows]
            self.status = [detail.get("status") for kind, _, _, detail in rows if kind == "invoke.result"]
            self.why = [detail.get("reason") for kind, _, _, detail in rows if kind == "invoke.denied"]
            self.asked, self.sent = steps[:1] == [ASKED], steps == [ASKED, SENT]
            self.owned = all(principal == who for _, principal, _, _ in rows) and \
                len({detail.get("request_id") for *_, detail in rows}) <= 1
            self.ordered = [row[0] for row in rows] == sorted((row[0] for row in rows), key=lambda kind: kind != "invoke.authorize")
            self.ran = ran(tool)
            # Sent: one result. A result that says completed needs an upstream that finished.
            # Not sent: none, or, once authorized, one that says so: given up while being authorized again.
            results = [(row[4], row[5]) for row in self.rows if row[0] == "invoke.result"]
            unsent = not results or (self.asked and results == [("cancelled", "caller cancelled; not_sent")])
            self.sound = self.owned and self.ordered and self.ran.count("start") <= 1 and (
                (self.sent and len(self.status) == 1 and not self.why) if self.sent else
                (unsent and not self.ran and steps in ([], [ASKED]) and not self.why)) \
                and (self.status != ["completed"] or "done" in self.ran)

        def __repr__(self):
            return f"{self.rows}, upstream {self.ran}"

    def begin(who, kind, mount=None, name=None, first=(), **arguments):
        return subprocess.Popen([*first, work / (mount or who) / "tools/omnilink_call", "--name", name or f"notes__{who}_{kind}", "--arguments",
                                 json.dumps(arguments)], env=run.env, text=True, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)

    def finish(child):
        out, err = child.communicate(timeout=LIMIT + 20)
        return child.returncode, out + err

    def settled(who, kind, seconds=12):
        """The records, once there is a result or none can be expected any more."""
        tool = f"{who}_{kind}"
        wait(lambda: Seen(who, tool).status, seconds)
        return Seen(who, tool)
    pool = concurrent.futures.ThreadPoolExecutor(80)

    def each(job, *items):
        return dict(zip(items, pool.map(lambda item: job(*item) if isinstance(item, tuple) else job(item), items)))

    # 1. Calls that end by themselves, and calls that are refused.
    if needed in "01":
        def simple(who, kind):
            arguments = {"error": {"how": "fail"}, "schema": {"seconds": "soon"}, "dies": {"how": "die"}}.get(kind, {})
            name = f"notes__nothing_{who}" if kind == "nothing" else None
            done = finish(begin(who, kind, name=name, **arguments))
            return done, Seen(who, f"nothing_{who}" if kind == "nothing" else f"{who}_{kind}")
        done = each(simple, *((who, kind) for who in WHO for kind in ("good", "error", "dies", "schema", "secret", "nothing")))
        for who in WHO:
            (code, said), seen = done[who, "good"]
            check(f"1: {who}: a call that succeeds: completed", code == 0 and json.loads(said) == {"result": f"{who}_good"} and seen.sound
                  and seen.status == ["completed"], (code, said, seen))
            (code, said), seen = done[who, "error"]
            check(f"1: {who}: a tool that reports an error: failed", code == 1 and "it failed, as asked" in said and seen.sound
                  and seen.status == ["failed"] and seen.ran == ["start", "done"], (code, said, seen))
            (code, said), seen = done[who, "dies"]
            check(f"1: {who}: an upstream that dies during the call: uncertain", code == 1 and seen.sound and seen.status == ["uncertain"]
                  and seen.ran == ["start"], (code, said, seen))
            (code, said), seen = done[who, "schema"]
            check(f"1: {who}: arguments of the wrong type: authorized, then refused, and never sent", code == 1 and seen.owned
                  and seen.asked and not seen.sent and seen.why == [g2.SCHEMA] and not seen.status and not seen.ran, (code, said, seen))
            (code, said), seen = done[who, "secret"]
            check(f"1: {who}: a tool without a grant: one denial, and never sent", code == 1 and g2.REFUSED in said and seen.owned
                  and [row[:3] for row in seen.rows] == [("invoke.authorize", who, "deny")] and not seen.ran, (code, said, seen))
            (code, said), seen = done[who, "nothing"]
            check(f"1: {who}: a name that is no tool: refused, with one record of it", code == 1 and g2.REFUSED in said and seen.owned
                  and [row[:2] for row in seen.rows] == [("invoke.denied", who)] and seen.why == ["unknown tool"], (code, said, seen))
        part_done(1)

    # 2. Calls whose caller goes away, one way each.
    def parent(pid):
        return int(Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[1])
    bridges = [(parent(pid), pid) for pid, command in g2.processes(work).items() if " serve " in command and " mount " not in command]
    check("2: control, each mcpfs has one bridge", sorted(one for one, _ in bridges) == sorted(d.pid for d in daemons.values()), bridges)

    def leave(who, kind):
        mount = {"kill_mcpfs": f"{who}-1", "kill_bridge": f"{who}-2"}.get(kind)
        child = begin(who, kind, mount, seconds=LONG)
        if not wait(lambda: ran(f"{who}_{kind}"), 10):
            return "never started", finish(child), Seen(who, f"{who}_{kind}")
        time.sleep(0.5)
        if kind in ("ctrl_c", "sigkill"):
            os.killpg(child.pid, signal.SIGINT if kind == "ctrl_c" else signal.SIGKILL)
        elif kind == "kill_mcpfs":
            daemons[mount].kill()
        elif kind == "kill_bridge":
            mine = [pid for one, pid in bridges if one == daemons[mount].pid]
            for pid in mine:
                os.kill(pid, signal.SIGKILL)
            if len(mine) != 1 or not wait(lambda: not Path(f"/proc/{mine[0]}/fd/0").exists(), 2):
                return f"bridges killed: {mine}", finish(child), settled(who, kind, 20)
        return "", finish(child), settled(who, kind, 20)
    if needed in "02":
        done = each(leave, *((who, kind) for who in WHO for kind in ("limit", "ctrl_c", "sigkill", "kill_mcpfs", "kill_bridge")))
        for who in WHO:
            for kind, name in (("limit", "the time limit"), ("ctrl_c", "Ctrl-C"), ("sigkill", "SIGKILL to the command")):
                problem, (code, said), seen = done[who, kind]
                check(f"2: {who}: {name}: uncertain, and ran once", not problem and code != 0 and seen.sound
                      and seen.status == ["uncertain"] and seen.ran == ["start", "cancelled"], (problem, code, said, seen))
        # OmniLink does not take a lost connection for a cancellation, so these may still be running.
        for who in WHO:
            for kind, name in (("kill_mcpfs", "mcpfs is killed"), ("kill_bridge", "the bridge is killed")):
                problem, (code, said), seen = done[who, kind]
                if not seen.status:
                    print(f"     {who}: {name}: no result while the call is still under way: {seen.ran}")
                    wait(lambda: Seen(who, f"{who}_{kind}").status, LONG + 20)
                    seen = Seen(who, f"{who}_{kind}")
                print(f"     {who}: {name}: {seen.status}, {seen.rows[-1][5]}, upstream {seen.ran}")
                check(f"2: {who}: {name}: one result, true to what ran", not problem and code != 0 and seen.sound
                      and seen.ran.count("start") == 1 and (seen.status == ["completed"]) == ("done" in seen.ran), (problem, code, said, seen))
        part_done(2)

    # 3. Interruptions around the end of a call, and around its start. Any outcome will do, if it is true.
    def undisturbed(who, kind):
        began = time.time()
        code = finish(begin(who, kind, seconds=0.5))[0]
        return code, time.time() - began, Seen(who, f"{who}_{kind}")
    if needed in "03":
        first = each(undisturbed, *((who, "again") for who in WHO))
        whole = max(took for _, took, _ in first.values())
        check("3: control, undisturbed calls complete", all(code == 0 and seen.sound and seen.status == ["completed"]
                                                            for code, _, seen in first.values()), first)

        def raced(who, kind, number):
            how = ("INT", "TERM", "KILL")[number % 3]
            if kind == "late":          # spread over the end of the call, counted from its start
                child = begin(who, f"{kind}{number}", seconds=0.5)
                wait(lambda: ran(f"{who}_{kind}{number}"), 10)
                time.sleep(0.3 + 1.5 * number / (RACES - 1))
                child.send_signal(getattr(signal, f"SIG{how}"))
            else:                       # from 1 ms to a whole call after its command starts, most of them early
                after = max(0.001, whole * (number / (RACES - 1)) ** 2)
                child = begin(who, f"{kind}{number}", first=("timeout", "-s", how, f"{after:.3f}"), seconds=0.5)
            return finish(child)[0]
        races = {}
        for kind in ("late", "early"):
            for part in range(0, RACES, 8):
                races |= each(raced, *((who, kind, n) for who in WHO for n in range(part, min(part + 8, RACES))))
        time.sleep(6)       # longer than OmniLink takes to give up on a cancellation
        seen = {(who, kind, n): Seen(who, f"{who}_{kind}{n}") for who, kind, n in races}
        sent = [s for s in seen.values() if s.sent]
        count = {status: sum(s.status == [status] for s in sent) for status in ("completed", "uncertain", "cancelled", "failed")}
        print(f"     of {len(seen)} calls, {sum(code == 0 for code in races.values())} beat the signal; {len(sent)} were sent: {count}")
        print(f"     not sent: {sum(s.asked and not s.sent for s in seen.values())} were authorized once, and given up before the "
              f"second time; {sum(not s.rows for s in seen.values())} never reached OmniLink")
        check("3: control, some were completed and some uncertain", count["completed"] and count["uncertain"], count)
        check("3: control, some were interrupted before they were sent", len(sent) < len(seen), len(sent))
        check("3: each that was sent has one result, and each that was not has none that says it ran",
              all(s.sound for s in seen.values()), {k: s for k, s in seen.items() if not s.sound})
        check("3: each command that succeeded is recorded as completed", all(seen[key].status == ["completed"] for key, code in races.items()
                                                                            if code == 0), seen)
        part_done(3)

    # 4. The gateway stops with calls under way: first properly, then killed, when it can record nothing more.
    for how, kind in ((signal.SIGTERM, "term"), (signal.SIGKILL, "kill")) if needed in "04" else ():
        keys = [(who, f"{kind}{n}") for who in WHO for n in range(STOPPED)]
        # The bridge opens a new session at most once in a call. With the session renewed before,
        # the calls below could be sent again, if the bridge did such a thing.
        warm = all(code == 0 for code, _, _ in each(undisturbed, *((who, f"warm_{kind}") for who in WHO)).values())
        children = {key: begin(*key, seconds=LONG) for key in keys}
        under_way = wait(lambda: all(ran(f"{who}_{one}") for who, one in keys), 11)
        gateways[-1].send_signal(how)
        ended = wait(lambda: gateways[-1].poll() is not None, 20) and gateways[-1].returncode in (0, -how)
        check(f"4: {how.name}: control, the calls were under way and the gateway ended", warm and under_way and ended,
              (gateways[-1].returncode, [ran(f"{who}_{one}") for who, one in keys]))
        check(f"4: {how.name}: control, the gateway starts again", start(), (work / f"gateway-{len(gateways) - 1}.log").read_text()[-500:])
        codes = {key: finish(child)[0] for key, child in children.items()}
        check(f"4: {how.name}: no command reports success", all(codes.values()), codes)
        time.sleep(1)
        seen = {key: Seen(key[0], "_".join(key)) for key in keys}
        if how == signal.SIGTERM:
            check("4: SIGTERM: each call under way is recorded uncertain, once", all(s.sound and s.status == ["uncertain"] for s in seen.values()), seen)
        else:
            print(f"     killed: {sum(not s.status for s in seen.values())} of {len(seen)} calls have an authorization and no result")
            check("4: SIGKILL: each has its authorization, and none a result that is not true", all(
                s.owned and s.sent and len(s.status) <= 1 and "completed" not in s.status for s in seen.values()), seen)
        check(f"4: {how.name}: each ran once", all(s.ran.count("start") == 1 for s in seen.values()), seen)
    part_done(4)
    if needed in "0":
        done = each(undisturbed, *((who, "back") for who in WHO))
        check("4: afterwards a call on the same mounts is completed", all(code == 0 and seen.sound and seen.status == ["completed"]
                                                                         for code, _, seen in done.values()), done)

    # 5. The whole log.
    if needed in "0":
        everything = {tool: Seen(who, tool) for who in WHO for tool in tools[who]}
        killed = {tool for tool in everything if re.search(r"_kill\d", tool)}
        unsound = {tool: s for tool, s in everything.items() if tool not in killed and not s.sound and "schema" not in tool}
        check("5: every call that was sent has one result, except when the gateway was killed", not unsound, unsound)
        check("5: no call ran twice", all(s.ran.count("start") <= 1 for s in everything.values()))
        with contextlib.closing(sqlite3.connect(f"file:{database}?mode=ro", uri=True)) as db:
            known = {f"mcp:notes/{tool}" for who in WHO for tool in [*tools[who], f"{who}_secret"]}
            rows = db.execute("SELECT kind, capability_id, principal_id, detail FROM audit_events WHERE kind LIKE 'invoke.%'").fetchall()
            text = "\n".join(line for line in db.iterdump() if "audit_events" in line)
        strange = [row for row in rows if row[1] not in known and "nothing_" not in row[3]]
        check("5: the log has no record of a call that nobody made", not strange, strange)
        stored = json.loads(credentials.read_text())
        secrets = [static, *(value for key, value in stored.items() if key.endswith("token") and isinstance(value, str))]
        check("5: control, the tokens are known", len(secrets) == 3, len(secrets))
        check("5: no token is in the audit log", len(text) > 1000 and not any(value in text for value in secrets), len(text))

    # 6. Nothing stays behind.
    check("6: control, the process check sees this run", len(g2.processes(work)) >= 5, len(g2.processes(work)))
    for name in WHO:
        check(f"6: the {name} mcpfs exits 0 after unmounting", g5.released(work / name, daemons[name])
              and wait(lambda: daemons[name].poll() is not None, 10) and daemons[name].returncode == 0, daemons[name].returncode)
    for name, daemon in daemons.items():
        if name not in WHO:             # their mcpfs or bridge was killed
            subprocess.run(["fusermount3", "-uz", work / name], check=False, stderr=subprocess.DEVNULL)
    gateways[-1].send_signal(signal.SIGTERM)
    check("6: the gateway stops cleanly", wait(lambda: gateways[-1].poll() is not None, 20)
          and gateways[-1].returncode in (0, -signal.SIGTERM), gateways[-1].returncode)
    if fault == "process":
        subprocess.Popen(["sleep", "60"], env=run.env, start_new_session=True)
        wait(lambda: g2.processes(work), 5)         # its environment reads as empty for a moment after the start
    check("6: no process left", wait(lambda: not g2.processes(work), LONG + 10), g2.processes(work))
    check("6: no mount left", not g2.mounts(work), g2.mounts(work))


def main():
    fault = os.environ.pop("G8_FAULT", None) or None
    for name, path in (("G8 harness", HERE), ("G5 helpers", g5.HERE), ("G4 helpers", g4.HERE), ("G3 helpers", g3.HERE),
                       ("G2 helpers", g2.HERE), ("bridge", g2.BRIDGE), ("patched mcpfs-fusefs", MCPFS)):
        print(f"{name}, sha256 {hashlib.sha256(path.read_bytes()).hexdigest()}")
    import omnilink
    source, text = Path(omnilink.__file__).parent, hashlib.sha256()
    for path in sorted(source.rglob("*.py")):
        text.update(path.relative_to(source).as_posix().encode() + b"\0" + path.read_bytes())
    print(f"OmniLink's Python files, sha256 {text.hexdigest()}")
    print(f"{time.strftime('%FT%TZ', time.gmtime())}, uid {os.getuid()}, {os.uname().release}, Python {sys.version.split()[0]}")
    work, finished = Path(tempfile.mkdtemp(prefix="mcpfs-g8.")), False
    run = g2.Run(work)
    try:
        gate(run, fault)
        finished = True
    except BaseException as error:  # report whatever happened, clean up, and fail
        where = [f"{Path(step.filename).name}:{step.lineno}" for step in traceback.extract_tb(error.__traceback__)]
        check("ended early", False, f"{error!r} {where}")
    finally:
        for mount in g2.mounts(work):
            subprocess.run(["fusermount3", "-uz", mount], check=False)
        for pid in g2.processes(work):
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        for child in run.children:
            child.wait()
        shutil.rmtree(work)
    if finished:
        ran = g2.passed + g2.failed
        check("6: every check ran", ran == EXPECT, f"{ran} of {EXPECT}")
    print(f"     {len(os.listdir('/proc/self/fd'))} files open at the end")
    print(f"{g2.passed} passed, {g2.failed} failed")
    print("G8 FAIL" if g2.failed or not finished else "G8 PASS")
    return 1 if g2.failed or not finished else 0


def self_test():
    """Each fault must be noticed by its own check, which must pass in an unbroken run."""
    def one(name):
        return subprocess.run([sys.executable, str(HERE)], env={**os.environ, "G8_FAULT": name}, text=True, timeout=600,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    done = {"": one("")}            # alone; the broken ones, which stop early, three at a time
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        done |= zip(FAULTS, pool.map(one, FAULTS))
    bad = 0
    for name, message in FAULTS.items():
        noticed = done[name].returncode == 1 and f"FAIL {message}: " in done[name].stdout and "G8 FAIL" in done[name].stdout
        clean = f"PASS {message}\n" in done[""].stdout or (name == "abort" and "FAIL ended early" not in done[""].stdout)
        bad += not (noticed and clean)
        print(f"{'PASS' if noticed and clean else 'FAIL'} {name}: exit {done[name].returncode}, FAIL {message}"
              + ("" if noticed else " (not noticed)") + ("" if clean else " (does not pass in the unbroken run)"), flush=True)
        for name in [] if noticed and clean else [name, ""]:
            print("\n".join(f"     {name or 'unbroken'}: {line}" for line in done[name].stdout.splitlines() if not line.startswith("PASS")))
    print("SELF-TEST FAIL" if bad else "SELF-TEST PASS")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(self_test() if sys.argv[1:] == ["--self-test"] else main())
