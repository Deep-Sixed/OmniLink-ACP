#!/usr/bin/env python3
"""G6: tools are granted and removed under live mounts, in both of OmniLink's ways.

    python g6-grants.py              the gate: exits 0 only if every check ran and passed
    python g6-grants.py --self-test  breaks the gate in eight ways; each must be noticed

Set-up as for G2 to G5, whose helpers and patched mcpfs this uses. Two principals, one with a
static token and one signed in with OAuth, have a mount each. Their grants change first through
the gateway's configuration file, then, after the test gateway's own database has moved to
registry mode, through the management API. Nothing is mounted again.
"""
import concurrent.futures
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
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve()
spec = importlib.util.spec_from_file_location("g5", HERE.with_name("g5-restart.py"))
g5 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g5)
g4, g3, g2, bridge = g5.g4, g5.g3, g5.g2, g5.bridge
check, wait = g2.check, g2.wait

MCPFS = g3.PATCHED
APPLIED = 30        # seconds OmniLink has to apply a changed file: it looks once a second, then starts the upstreams
ROUNDS = 4          # grant and remove through the API, on each mount
RACE = 10           # calls begun around one removal
HELD = 4            # seconds the call takes that is under way when its tool is removed
WHO = ("static", "signed")
BEFORE = {"notes__keep", "notes__gone"}
AFTER = {"notes__keep", "notes__extra", "more__keep"}
FAULTS = {          # a deliberate break, and the check that must notice it
    "kept": "2: static: the next call to a removed tool is refused",
    "absent": "2: static: the next call to a new tool works",
    "bystander": "2: static: nothing changed for the other principal",
    "cached": "2: static: the next search follows",
    "late": "3: each next call to a removed tool is refused, and never sent",
    "remount": "4: the mounts are the same ones",
    "process": "5: no process left",
    "abort": "ended early",
}
EXPECT = 48

UPSTREAM = '''
import asyncio, json, sys, time
from fastmcp import FastMCP

server = FastMCP("notes")

def add(name):
    async def tool(label: str, seconds: float = 0) -> str:
        "Wait, then return the label."
        for event in ("start", "done"):
            with open(sys.argv[1], "a") as trace:
                trace.write(json.dumps([time.time(), event, name, label]) + "\\n")
            if event == "start":
                await asyncio.sleep(seconds)
        return label
    server.tool(tool, name=name, annotations={"readOnlyHint": True, "destructiveHint": False,
                                              "idempotentHint": True, "openWorldHint": False})

for name in sys.argv[2:]:
    add(name)
server.run(show_banner=False)
'''


def broken(fault):
    """A bridge that remembers the answers to searches."""
    if fault != "cached":
        return None
    text = g2.BRIDGE.read_text()
    old = "    async def request(self, message: dict) -> None:\n"
    assert text.count(old) == 1
    return text.replace(old, old + '''        params = message.get("params") or {}
        if params.get("name") == "omnilink_search":
            key, store = json.dumps(params.get("arguments"), sort_keys=True), self.__dict__.setdefault("store", {})
            if key in store:
                return self.write({**store[key], "id": message["id"]})
            write = self.write
            def remember(answer):
                if answer.get("id") == message["id"]:
                    store[key], self.write = answer, write
                write(answer)
            self.write = remember
''')


def gate(run, fault):
    from omnilink.auth import hash_token, new_token
    from omnilink.core.logins import totp, totp_step
    work, browser = run.work, g4.Browser()

    def part_done(number):
        if FAULTS.get(fault, "").startswith(f"{number}: ") or (fault == "abort" and number == 1):
            raise SystemExit(0)

    # 0. Set-up.
    (work / "upstream.py").write_text(UPSTREAM)
    trace, database = work / "upstream.trace", work / "gateway.db"
    static = new_token()
    allow = {who: ["mcp:notes/keep", "mcp:notes/gone"] for who in WHO}
    hashes = {"static": hash_token(static), "signed": hash_token(new_token())}

    def configuration():
        """Replaced in one step, so that the gateway never reads half a file."""
        text = json.dumps({
            "clients": [{"id": who, "token_sha256": hashes[who], "allow": allow[who], "profile": "search"} for who in WHO],
            "servers": [{"namespace": name, "transport": "stdio", "sandbox": False, "command": sys.executable,
                         "args": [str(work / "upstream.py"), str(trace), *tools]}
                        for name, tools in (("notes", ["keep", "gone", "extra"]), ("more", ["keep"]))]})
        os.replace(run.private("gateway.new", text), work / "gateway.json")
    configuration()

    def admin(*command, given=None):
        return subprocess.run([sys.executable, "-m", "omnilink.admin", "--database", database, *command], env=run.env,
                              input=given, capture_output=True, text=True, timeout=30, check=True).stdout
    root = re.search(r"om[a-z]{2}_\S+", admin("create-admin", "root", "--role", "admin"))[0]
    secret = re.search(r"\b[A-Z2-7]{32}\b", admin("set-admin-login", "root", "--passphrase-stdin", given=g4.PASSPHRASE + "\n"))[0]
    port, admin_port, oauth = g2.free_port(), g2.free_port(), g2.free_port()
    gateway = run.spawn("gateway", sys.executable, "-m", "omnilink.cli", "--config", work / "gateway.json", "--database", database,
                        "--port", port, "--admin-port", admin_port, "--oauth-port", oauth)

    def up():
        def one(number):
            with g2.socket.socket() as s:
                return s.connect_ex(("127.0.0.1", number)) == 0
        return gateway.poll() is not None or all(one(number) for number in (port, admin_port, oauth))
    check("0: the test gateway starts", wait(up, 30) and gateway.poll() is None, (work / "gateway.log").read_text()[-500:])
    check("0: it listens on loopback only", g2.listening(gateway.pid) == {"0100007F"}, g2.listening(gateway.pid))

    def rows(query, *values):
        with sqlite3.connect(f"file:{database}?mode=ro", uri=True) as db:
            return db.execute(query, values).fetchall()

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
    if text := broken(fault):
        script = work / "broken-bridge.py"
        script.write_text(text)
    token, daemons = run.private("static.token", static), {}
    run.env[g3.SETTING] = "120"

    def mount(name):
        access = {"static": ["--token-file", token, "--url", f"http://127.0.0.1:{port}/mcp"],
                  "signed": ["--credentials", credentials]}[name]
        (work / name).mkdir(exist_ok=True)
        daemons[name] = run.spawn(f"{name}-mount", MCPFS, "mount", "stdio://", work / name, "--", sys.executable, script,
                                  "serve", *access)
        return wait(lambda: os.path.ismount(work / name), 20)
    for name in WHO:
        check(f"0: the {name} mount is up", mount(name), (work / f"{name}-mount.log").read_text()[-500:])

    def mounted():
        return [line for line in Path("/proc/self/mountinfo").read_text().splitlines() if f" {work}/" in line], \
            [(daemon.pid, daemon.poll()) for daemon in daemons.values()], \
            [sorted(p.name for p in (work / name / "tools").iterdir()) for name in WHO]
    before = mounted()

    def starts():
        counts = {}
        for line in trace.read_text().splitlines() if trace.exists() else []:
            _, event, _, label = json.loads(line)
            counts[label] = counts.get(label, 0) + (event == "start")
        return counts
    calls = []

    class Call:
        def __init__(self, who, tool, label, seconds=0):
            self.who, self.tool, self.label, self.began = who, tool, label, time.time()
            done = subprocess.run([work / who / "tools/omnilink_call", "--name", tool, "--arguments",
                                   json.dumps({"label": label, "seconds": seconds})], env=run.env, text=True,
                                  stdin=subprocess.DEVNULL, capture_output=True, timeout=130)
            self.ended, self.code, self.said = time.time(), done.returncode, done.stdout + done.stderr
            self.ok = self.code == 0 and json.loads(done.stdout) == {"result": label}
            self.refused = self.code == 1 and g2.REFUSED in self.said
            calls.append(self)

        def __repr__(self):
            return f"{self.label} ({self.tool}): exit {self.code} after {self.ended - self.began:.1f} s, {self.said[:200]}"
    pool = concurrent.futures.ThreadPoolExecutor(40)

    def together(*jobs):
        """Each is the first of its kind after a change, so none waits for another."""
        return [job.result() for job in [pool.submit(*job) for job in jobs]]

    def looks(who, label, granted, refused):
        """A search, and a call to each tool named: what the principal can do now."""
        found, *done = together((lambda: run.search(who)[0],),
                                *((Call, who, tool, f"{label}-{tool}") for tool in [*sorted(granted), *sorted(refused)]))
        return found, done[:len(granted)], done[len(granted):]

    # 1. Before any change.
    for who in WHO:
        found, good, bad = looks(who, f"{who}-1", BEFORE, {"notes__extra", "more__keep"})
        check(f"1: {who}: search finds the granted tools only", found == BEFORE, found)
        check(f"1: {who}: they work, and the others are refused", all(c.ok for c in good) and all(c.refused for c in bad), good + bad)
    part_done(1)

    # 2. The configuration file, one principal at a time. The other calls on throughout.
    steady, going = [], True

    def keep_calling():
        count = 0
        while going:
            steady.extend(together(*((Call, who, "notes__keep", f"{who}-steady-{count}") for who in WHO)))
            count += 1
    caller = pool.submit(keep_calling)

    def active(who):
        return {row[0] for row in rows("SELECT target FROM grants WHERE subject_id = ? AND state = 'active' AND "
                                       "target_kind = 'capability'", who)}
    for who, other in (WHO, WHO[::-1]) if fault is None else [WHO]:
        others = {name.replace("__", "/") for name in run.search(other)[0]}
        new = ["mcp:notes/keep", "mcp:notes/extra", "mcp:more/keep"]
        allow[who] = new + ["mcp:notes/gone"] if fault == "kept" else new[:1] if fault == "absent" else new
        if fault == "bystander":
            allow[other] = ["mcp:notes/keep"]
        began = time.time()
        configuration()
        applied = wait(lambda: active(who) == set(allow[who]) and active(other) == set(allow[other]), APPLIED)
        print(f"     {who}: in force {time.time() - began:.1f} s after the file was replaced")
        check(f"2: {who}: control, OmniLink applied the file", applied, (active(who), allow[who]))
        found, good, bad = looks(who, f"{who}-2", AFTER, {"notes__gone"})
        check(f"2: {who}: the next call to a new tool works", all(c.ok for c in good), good)
        check(f"2: {who}: the next call to a removed tool is refused", bad[0].refused and not starts().get(bad[0].label), bad)
        check(f"2: {who}: the next search follows", found == AFTER, found)
        now = {name.replace("__", "/") for name in run.search(other)[0]}
        check(f"2: {who}: nothing changed for the other principal", now == others, (now, others))
    going = False
    caller.result()
    counts = starts()
    check("2: control, calls to a tool that stays went on meanwhile", len(steady) >= 6, len(steady))
    check("2: every one of them succeeded and ran once", all(c.ok and counts.get(c.label) == 1 for c in steady),
          [c for c in steady if not c.ok])
    part_done(2)

    # 3. The management API. A change is in force once it has answered.
    def api(method, path, body=None):
        request = urllib.request.Request(f"http://127.0.0.1:{admin_port}/api/v1{path}", method=method,
                                         data=None if body is None else json.dumps(body).encode(),
                                         headers={"Authorization": f"Bearer {root}", "Content-Type": "application/json"})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=60) as response:
            return json.load(response)

    def listed(path):
        answer = api("GET", path)
        return answer if isinstance(answer, list) else next(v for v in answer.values() if isinstance(v, list))
    moved = api("POST", "/migrate", {})
    check("3: control, the test gateway is in registry mode", moved.get("migrated") is True, moved)
    authority = {row["capability_id"]: row["authority"] for row in listed("/capabilities")}

    def grant(who, capability):
        return api("POST", "/grants", {"client": who, "capability": capability, "authority": authority[capability]})

    def remove(who, target):
        ident, = (row["id"] for row in listed(f"/grants?subject={who}&state=active") if row["target"] == target)
        answer = api("DELETE", f"/grants/{ident}", {})
        return answer["state"] == "revoked"
    found, good, bad = zip(*(looks(who, f"{who}-3", AFTER, {"notes__gone"}) for who in WHO))
    check("3: the move itself changes nothing", all(f == AFTER for f in found) and all(c.ok for g in good for c in g)
          and all(c.refused for b in bad for c in b), (found, good, bad))
    worked, stopped, searches = [], [], []
    for number in range(ROUNDS if fault is None else 1):
        for who in WHO:
            grant(who, "mcp:notes/gone")
            found, good, _ = looks(who, f"{who}-new-{number}", {"notes__gone"}, set())
            worked += good
            searches.append(found == AFTER | {"notes__gone"})
            if fault == "late":
                pool.submit(lambda who=who: (time.sleep(6), remove(who, "mcp:notes/gone")))
            else:
                remove(who, "mcp:notes/gone")
            found, _, bad = looks(who, f"{who}-old-{number}", set(), {"notes__gone"})
            stopped += bad
            searches.append(found == AFTER)
            if fault == "late":
                time.sleep(7)
    counts = starts()
    check("3: each next call to a new tool works, and runs once", all(c.ok and counts.get(c.label) == 1 for c in worked), worked)
    check("3: each next call to a removed tool is refused, and never sent",
          all(c.refused and not counts.get(c.label) for c in stopped), stopped)
    check("3: each next search follows", all(searches), searches)
    part_done(3)
    remove("static", "more")
    found, good, bad = looks("static", "static-upstream", {"notes__keep"}, {"more__keep"})
    check("3: without access to the upstream, its tool is refused and not found", good[0].ok and bad[0].refused
          and found == AFTER - {"more__keep"}, (found, good, bad))
    grant("static", "mcp:more/keep")
    check("3: and works again when that is granted again", Call("static", "more__keep", "static-upstream-back").ok)

    # A call that OmniLink has already sent when its tool is removed completes.
    for who in WHO:
        grant(who, "mcp:notes/gone")
        slow = pool.submit(Call, who, "notes__gone", f"{who}-under-way", HELD)
        wait(lambda: starts().get(f"{who}-under-way"), 20)
        remove(who, "mcp:notes/gone")
        gone = time.time()
        after = Call(who, "notes__gone", f"{who}-after")
        slow = slow.result()
        check(f"3: {who}: a call under way when its tool is removed completes, once", slow.began < gone < slow.ended and slow.ok
              and starts()[slow.label] == 1, slow)
        check(f"3: {who}: the next one is refused meanwhile", after.refused and after.ended < slow.ended
              and not starts().get(after.label), after)

    # Calls begun just before, during and after one removal.
    grant("signed", "mcp:notes/gone")
    racing = []
    for number in range(RACE):
        racing.append(pool.submit(Call, "signed", "notes__gone", f"race-{number}"))
        if number == RACE // 2:
            taken = pool.submit(lambda: (remove("signed", "mcp:notes/gone"), time.time())[1])
        time.sleep(0.15)
    taken, racing = taken.result(), [job.result() for job in racing]
    time.sleep(1)
    counts = starts()
    print(f"     around one removal: {sum(c.ok for c in racing)} calls succeeded, {sum(c.refused for c in racing)} were refused")
    check("3: control, the removal fell between them", 0 < sum(c.ok for c in racing) < RACE, racing)
    check("3: each succeeded and ran once, or was refused and never ran",
          all((c.ok and counts.get(c.label) == 1) or (c.refused and not counts.get(c.label)) for c in racing), racing)
    check("3: none begun after the removal succeeded", all(c.refused for c in racing if c.began > taken), (taken, racing))

    # 4. Accounts.
    if fault == "remount":
        subprocess.run(["fusermount3", "-u", work / "static"], check=False)
        daemons["static"].wait(20)
        mount("static")
    check("4: the mounts are the same ones", mounted() == before, (mounted(), before))
    part_done(4)
    counts = starts()
    check("4: over the whole run, every call succeeded and ran once, or was refused and never ran",
          all((c.ok and counts.get(c.label) == 1) or (c.refused and not counts.get(c.label)) for c in calls)
          and set(counts) <= {c.label for c in calls}, [c for c in calls if not (c.ok or c.refused)])
    for who in WHO:
        completed = rows("SELECT count(*) FROM audit_events WHERE kind = 'invoke.result' AND principal_id = ? AND "
                         "json_extract(detail, '$.status') = 'completed'", who)[0][0]
        check(f"4: {who}: OmniLink recorded a completed result for each call that succeeded",
              completed == sum(c.ok for c in calls if c.who == who), completed)
        denied = rows("SELECT count(*) FROM audit_events WHERE principal_id = ? AND (kind = 'invoke.denied' OR "
                      "(kind = 'invoke.authorize' AND outcome = 'deny'))", who)[0][0]
        check(f"4: {who}: and a denial for each that was refused", denied == sum(c.refused for c in calls if c.who == who), denied)
    print("     reasons:", dict(rows("SELECT json_extract(detail, '$.reason'), count(*) FROM audit_events WHERE kind = 'invoke.denied' "
                                     "OR (kind = 'invoke.authorize' AND outcome = 'deny') GROUP BY 1")))
    changed = dict(rows("SELECT kind, count(*) FROM audit_events WHERE kind IN ('grant.created', 'grant.revoked') GROUP BY 1"))
    check("4: and every change of a grant", changed.get("grant.revoked", 0) == 2 + 2 * ROUNDS + 1 + 2 + 1
          and changed.get("grant.created", 0) >= 2 * ROUNDS + 1 + 2 + 1, changed)

    # 5. Nothing stays behind.
    check("5: control, the process check sees this run", len(g2.processes(work)) >= 5, len(g2.processes(work)))
    for name, daemon in daemons.items():
        check(f"5: the {name} mcpfs exits 0 after unmounting", g5.released(work / name, daemon)
              and wait(lambda: daemon.poll() is not None, 10) and daemon.returncode == 0, daemon.returncode)
    gateway.send_signal(signal.SIGTERM)
    check("5: the gateway stops cleanly", wait(lambda: gateway.poll() is not None, 20)
          and gateway.returncode in (0, -signal.SIGTERM), gateway.returncode)
    if fault == "process":
        subprocess.Popen(["sleep", "60"], env=run.env, start_new_session=True)
        wait(lambda: g2.processes(work), 5)         # its environment reads as empty for a moment after the start
    check("5: no process left", wait(lambda: not g2.processes(work), 5), g2.processes(work))
    check("5: no mount left", not g2.mounts(work), g2.mounts(work))


def main():
    fault = os.environ.pop("G6_FAULT", None) or None
    for name, path in (("G6 harness", HERE), ("G5 helpers", g5.HERE), ("G4 helpers", g4.HERE), ("G3 helpers", g3.HERE),
                       ("G2 helpers", g2.HERE), ("bridge", g2.BRIDGE), ("patched mcpfs-fusefs", MCPFS)):
        print(f"{name}, sha256 {hashlib.sha256(path.read_bytes()).hexdigest()}")
    print(f"{time.strftime('%FT%TZ', time.gmtime())}, uid {os.getuid()}, {os.uname().release}, Python {sys.version.split()[0]}")
    work, finished = Path(tempfile.mkdtemp(prefix="mcpfs-g6.")), False
    run = g2.Run(work)
    try:
        gate(run, fault)
        finished = True
    except BaseException as error:  # report whatever happened, clean up, and fail
        seen = error.read().decode(errors="replace")[:300] if isinstance(error, urllib.error.HTTPError) else ""
        check("ended early", False, f"{error!r} {seen}")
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
        check("5: every check ran", ran == EXPECT, f"{ran} of {EXPECT}")
    print(f"{g2.passed} passed, {g2.failed} failed")
    print("G6 FAIL" if g2.failed or not finished else "G6 PASS")
    return 1 if g2.failed or not finished else 0


def self_test():
    """Each fault must be noticed by its own check, which must pass in an unbroken run."""
    done = {name: subprocess.run([sys.executable, str(HERE)], env={**os.environ, "G6_FAULT": name}, text=True, timeout=400,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT) for name in ["", *FAULTS]}
    bad = 0
    for name, message in FAULTS.items():
        noticed = done[name].returncode == 1 and f"FAIL {message}: " in done[name].stdout and "G6 FAIL" in done[name].stdout
        clean = f"FAIL {message}" not in done[""].stdout
        bad += not (noticed and clean)
        print(f"{'PASS' if noticed and clean else 'FAIL'} {name}: exit {done[name].returncode}, FAIL {message}"
              + ("" if noticed else " (not noticed)") + ("" if clean else " (fails in the unbroken run too)"), flush=True)
        for name in [] if noticed and clean else [name, ""]:
            print("\n".join(f"     {name or 'unbroken'}: {line}" for line in done[name].stdout.splitlines() if not line.startswith("PASS")))
    print("SELF-TEST FAIL" if bad else "SELF-TEST PASS")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(self_test() if sys.argv[1:] == ["--self-test"] else main())
