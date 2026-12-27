#!/usr/bin/env python3
"""G5: the local gateway restarts under mcpfs and the bridge, and stays away for longer.

    python g5-restart.py              the gate: exits 0 only if every check ran and passed
    python g5-restart.py --self-test  breaks the gate in seven ways; each must be noticed

Set-up as for G2 to G4, whose helpers and patched mcpfs this uses. The gateway is stopped
with SIGTERM and with SIGKILL while calls keep coming on two mounts: one with a static
token, one signed in with OAuth whose token must be refreshed while the gateway is down.
"""
import concurrent.futures
import fcntl
import hashlib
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
from pathlib import Path

import importlib.util

HERE = Path(__file__).resolve()
spec = importlib.util.spec_from_file_location("g4", HERE.with_name("g4-oauth.py"))
g4 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g4)
g3, g2, bridge = g4.g3, g4.g2, g4.bridge
check, wait = g2.check, g2.wait

MCPFS = g3.PATCHED
STOPS = [signal.SIGTERM, signal.SIGKILL, signal.SIGTERM, signal.SIGKILL]
DOWN = 2.0          # seconds the gateway stays away in a restart, besides its own start
EVERY = 0.3         # a call begins on each mount this often
PATIENCE = bridge.RECONNECT_SECONDS
BRIEF = 10          # the time limit of the third mount
LIMIT = 120         # and of the others: no part of this gate, so well out of the way
AT_ONCE = 8         # calls waiting on a mount. OmniLink refuses more than 32 of one principal, and
                    # starts a process for each: on a busy machine, 28 at once took 28 s without a restart
HELD = 60           # how long something outside this run may keep a mount that was unmounted here
UNREACHABLE, NOT_RUN, UNKNOWN = "OmniLink cannot be reached", "not carried out", "outcome is unknown"
FAULTS = {          # a deliberate break, and the check that must notice it
    "impatient": "2: calls begun while the gateway is down succeed, with a static token",
    "refresh": "2: calls begun while the gateway is down succeed, signed in with OAuth",
    "replay": "2: no call ran twice",
    "patient": "3: a longer outage ends in a clear error, in time",
    "late": "3: no call that ended during the outage runs afterwards",
    "process": "5: no process left",
    "abort": "ended early",
}
EXPECT = 38


def broken(fault):
    """The bridge, or a copy with the fault."""
    changes = {
        "impatient": [("RECONNECT_SECONDS = 30.0", "RECONNECT_SECONDS = 0.5")],
        "patient": [("RECONNECT_SECONDS = 30.0", "RECONNECT_SECONDS = 45.0")],
        "refresh": [("        except UNSENT:                             # the refresh token was not used\n            raise\n", "")],
        "replay": [("UNSENT = (", "UNSENT = (httpx.RemoteProtocolError, httpx.ReadError, ")],
        "late": [('while message["id"] not in self.cancelled:', "while True:"), ("            running.cancel()\n", "            pass\n")],
    }.get(fault)
    if not changes:
        return None
    text = g2.BRIDGE.read_text()
    for old, new in changes:
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    return text


def released(mount, daemon):
    """Unmount, and wait until the kernel has let go of the mount. A program with a mount
    namespace of its own, such as a sandbox that a desktop starts, may hold a copy: mcpfs then
    serves on, rightly, however long that lasts. Says who, if it can be seen."""
    device = os.stat(mount).st_dev
    connection = Path(f"/sys/fs/fuse/connections/{os.minor(device)}")
    if not (known := connection.exists()):
        print("     /sys/fs/fuse/connections does not show the mount: is fusectl mounted?")
    done = subprocess.run(["fusermount3", "-u", mount], check=False).returncode == 0
    began, holders = time.time(), set()
    while known and connection.exists() and daemon.poll() is None and time.time() < began + HELD:
        if time.time() > began + 1:
            for entry in Path("/proc").glob("[0-9]*"):
                try:
                    if f" {os.major(device)}:{os.minor(device)} " in (entry / "mountinfo").read_text():
                        holders.add(f"{(entry / 'comm').read_text().strip()} ({entry.name})")
                except OSError:
                    pass
        time.sleep(0.2)
    if (took := time.time() - began) > 1:
        print(f"     something outside this run held {mount.name} for {took:.0f} s: {sorted(holders) or 'not visible to this user'}")
    return done and known


def gate(run, fault):
    from omnilink.auth import hash_token, new_token
    from omnilink.core.logins import totp, totp_step
    work, browser = run.work, g4.Browser()

    def part_done(number):
        if FAULTS.get(fault, "").startswith(f"{number}: ") or (fault == "abort" and number == 1):
            raise SystemExit(0)

    # 0. Set-up.
    (work / "upstream.py").write_text(g3.UPSTREAM)
    trace, database = work / "upstream.trace", work / "gateway.db"
    static = new_token()
    config = run.private("gateway.json", json.dumps({
        "clients": [{"id": who, "token_sha256": hash_token(token), "allow": ["mcp:clock/pause"], "profile": "search"}
                    for who, token in (("static", static), ("signed", new_token()))],
        "servers": [{"namespace": "clock", "transport": "stdio", "sandbox": False, "command": sys.executable,
                     "args": [str(work / "upstream.py"), str(trace)]}]}))

    def admin(*command, given=None):
        return subprocess.run([sys.executable, "-m", "omnilink.admin", "--database", database, *command], env=run.env,
                              input=given, capture_output=True, text=True, timeout=30, check=True).stdout
    admin("create-admin", "root", "--role", "admin")
    secret = re.search(r"\b[A-Z2-7]{32}\b", admin("set-admin-login", "root", "--passphrase-stdin", given=g4.PASSPHRASE + "\n"))[0]
    port, admin_port, oauth = g2.free_port(), g2.free_port(), g2.free_port()
    gateways = []

    def answers():
        def one(number):
            with g2.socket.socket() as s:
                return s.connect_ex(("127.0.0.1", number)) == 0
        return [one(port), one(oauth)]

    def start():
        gateway = run.spawn(f"gateway-{len(gateways)}", sys.executable, "-m", "omnilink.cli", "--config", config, "--database",
                            database, "--port", port, "--admin-port", admin_port, "--oauth-port", oauth)
        gateways.append(gateway)
        return wait(lambda: gateway.poll() is not None or all(answers()), 30) and gateway.poll() is None

    def stop(how):
        """Stop the gateway. Returns when each mount's listener stopped taking connections, and whether it
        ended. On SIGTERM one listener can close seconds before the other."""
        gateways[-1].send_signal(how)
        closed = {}
        while len(closed) < 2:
            for mount, up in zip(("static", "signed"), answers()):
                if not up:
                    closed.setdefault(mount, time.time())
            time.sleep(0.005)
        return closed, wait(lambda: gateways[-1].poll() is not None, 20) and gateways[-1].returncode in (0, -how)
    check("0: the test gateway starts", start(), (work / "gateway-0.log").read_text()[-500:])
    check("0: it listens on loopback only", g2.listening(gateways[0].pid) == {"0100007F"}, g2.listening(gateways[0].pid))

    def rows(query):
        with sqlite3.connect(f"file:{database}?mode=ro", uri=True) as db:
            return db.execute(query).fetchall()

    def events(kind):
        return rows(f"SELECT count(*) FROM audit_events WHERE kind = '{kind}'")[0][0]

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

    def expire():
        """The next call must have the token refreshed. Under the lock the bridge uses."""
        with open(f"{credentials}.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            bridge.write_private(credentials, {**json.loads(credentials.read_text()), "expires_at": 0})
    script = g2.BRIDGE
    if text := broken(fault):
        script = work / "broken-bridge.py"
        script.write_text(text)
    token, daemons = run.private("static.token", static), {}
    by_token = ["--token-file", token, "--url", f"http://127.0.0.1:{port}/mcp"]
    for name, access, limit in (("static", by_token, LIMIT), ("signed", ["--credentials", credentials], LIMIT),
                                ("brief", by_token, BRIEF)):
        (work / name).mkdir()
        run.env[g3.SETTING] = str(limit)
        daemons[name] = run.spawn(f"{name}-mount", MCPFS, "mount", "stdio://", work / name, "--", sys.executable, script,
                                  "serve", *access)
        check(f"0: the {name} mount is up", wait(lambda: os.path.ismount(work / name), 20),
              (work / f"{name}-mount.log").read_text()[-500:])

    def mounted():
        return [line for line in Path("/proc/self/mountinfo").read_text().splitlines() if f" {work}/" in line], \
            [daemon.poll() for daemon in daemons.values()]
    before = mounted()

    def starts():
        """How often each call reached the upstream."""
        counts = {}
        for line in trace.read_text().splitlines() if trace.exists() else []:
            _, event, label = json.loads(line)
            counts[label] = counts.get(label, 0) + (event == "start")
        return counts

    class Call:
        def __init__(self, mount, label, seconds=0.1, kill=None):
            self.mount, self.label, self.began = mount, label, time.time()
            child = subprocess.Popen([work / mount / "tools/omnilink_call", "--name", "clock__pause", "--arguments",
                                      json.dumps({"seconds": seconds, "label": label})], env=run.env, text=True,
                                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            if kill:
                time.sleep(kill)
                child.kill()
            out, err = child.communicate(timeout=LIMIT + 10)
            self.ended, self.code, self.said = time.time(), child.returncode, out + err
            self.ok = self.code == 0 and json.loads(out) == {"result": label}
            self.unknown = self.code == 1 and UNKNOWN in self.said and NOT_RUN not in self.said

        def __repr__(self):
            return f"{self.label}: exit {self.code} after {self.ended - self.began:.1f} s, {self.said[:200]}"
    pool = concurrent.futures.ThreadPoolExecutor(120)
    calls = []

    def finish(jobs):
        done = [job.result() for job in jobs]
        calls.extend(done)
        return done

    # 1. Before anything happens.
    done = finish([pool.submit(Call, name, f"{name}-first") for name in daemons])
    check("1: a call succeeds on every mount", all(c.ok for c in done), done)
    part_done(1)

    # 2. Restarts. Calls begin all the time on both mounts, and a slow one is under way on each.
    caught, waited, refreshes, ended, up = [], [], [], [], []
    needed = FAULTS.get(fault, "2: ")[0]        # a broken run goes straight to the part that must notice
    for number, how in enumerate(STOPS if fault is None else STOPS[:2] if needed == "2" else []):
        slow = [pool.submit(Call, name, f"{name}-{number}-slow", 6) for name in ("static", "signed")]
        wait(lambda: all(starts().get(f"{name}-{number}-slow") for name in ("static", "signed")), 10)
        jobs, going = [], True

        def keep_calling():
            count = 0
            while going:
                for name in ("static", "signed"):
                    mine = [job for owner, job in jobs if owner == name]
                    if sum(not job.done() for job in mine) < AT_ONCE:
                        jobs.append((name, pool.submit(Call, name, f"{name}-{number}-{count}")))
                count += 1
                time.sleep(EVERY)
        caller = pool.submit(keep_calling)
        time.sleep(1.5)
        closed, clean = stop(how)
        ended.append(clean)
        refreshed = events("oauth.token_refreshed")
        expire()
        time.sleep(DOWN)
        back = time.time()
        up.append(start())
        time.sleep(1)
        going = False
        caller.result()
        done = finish(slow + [job for _, job in jobs])
        refreshes.append(events("oauth.token_refreshed") - refreshed)
        caught += [c for c in done if c.began < closed[c.mount]]
        waited += [c for c in done if closed[c.mount] <= c.began]
        down = [c for c in done if closed[c.mount] <= c.began < back]
        print(f"     {how.name}: {len(done)} calls, {len(down)} begun while it was down, "
              f"{sum(not c.ok for c in done if c.began < closed[c.mount])} under way were cut off, "
              f"listeners closed {abs(closed['static'] - closed['signed']):.1f} s apart")
    check("2: control, the gateway stopped and started each time", all(ended) and all(up), (ended, up))
    for name, kind in (("static", "with a static token"), ("signed", "signed in with OAuth")):
        mine = [c for c in waited if c.mount == name]
        check(f"2: control, enough calls began while it was down or later, {kind}", len(mine) >= 5 * len(ended), len(mine))
        check(f"2: calls begun while the gateway is down succeed, {kind}", all(c.ok for c in mine), [c for c in mine if not c.ok])
    counts = starts()
    check("2: each of them ran once", all(counts.get(c.label) == 1 for c in waited),
          [(c, counts.get(c.label)) for c in waited if counts.get(c.label) != 1])
    cut = [c for c in caught if not c.ok]
    check("2: control, calls were under way at each stop, and some were cut off", sum("slow" in c.label for c in cut) == 2 * len(ended),
          cut)
    check("2: a call cut off says that its outcome is unknown", all(c.unknown for c in cut), [c for c in cut if not c.unknown])
    ran = sum(bool(counts.get(c.label)) for c in cut)
    print(f"     of {len(cut)} calls cut off, {ran} had reached the upstream")
    check("2: one that succeeded ran once", all(counts.get(c.label) == 1 for c in caught if c.ok))
    check("2: no call ran twice", max(counts.values()) == 1, {k: v for k, v in counts.items() if v > 1})
    denied = rows("SELECT json_extract(detail, '$.reason'), count(*) FROM audit_events WHERE kind = 'invoke.denied' GROUP BY 1")
    check("2: control, OmniLink refused no call, for load or anything else", not denied, denied)
    check("2: the token was refreshed once in each restart", refreshes == [1] * len(ended), refreshes)
    check("2: the mounts are the same ones", mounted() == before, (mounted(), before))
    part_done(2)

    # 3. A longer outage.
    _, clean = stop(signal.SIGTERM)
    check("3: control, the gateway stopped", clean and not any(answers()))
    expire()
    jobs = [pool.submit(Call, name, f"{name}-outage-{i}") for name in ("static", "signed") for i in range(3)]
    brief = pool.submit(Call, "brief", "brief-outage")
    killed = pool.submit(Call, "static", "killed-outage", kill=1.5)
    time.sleep(2)
    began = time.time()
    listed = subprocess.run(["ls", work / "static/tools"], env=run.env, capture_output=True, text=True, timeout=30)
    took = time.time() - began
    check("3: the mount still lists its tools meanwhile", listed.returncode == 0 and "omnilink_call" in listed.stdout and took < 2,
          (took, listed))
    brief, killed = finish([brief, killed])
    check("3: a call with a shorter time limit ends at the limit", brief.code == 1 and "timeout" in brief.said
          and BRIEF <= brief.ended - brief.began < BRIEF + 2, brief)
    check("3: control, a waiting command was killed", killed.code == -signal.SIGKILL, killed)
    done = finish(jobs)
    # The last retry can fall up to one delay (3 seconds) before the limit.
    check("3: a longer outage ends in a clear error, in time", all(c.code == 1 and UNREACHABLE in c.said and NOT_RUN in c.said
          and PATIENCE - 4 <= c.ended - c.began <= PATIENCE + 3 for c in done), done)
    # These two give up shortly before the gateway is back: a retry left over would then arrive.
    last = [pool.submit(Call, "brief", "brief-last"), pool.submit(Call, "static", "killed-last", kill=BRIEF)]
    finish(last)
    ended_calls = [brief, killed, *done, *(job.result() for job in last)]
    check("3: the gateway is started again", start(), (work / f"gateway-{len(gateways) - 1}.log").read_text()[-500:])
    done = finish([pool.submit(Call, name, f"{name}-recovered-{i}") for name in daemons for i in range(3)])
    check("3: every mount recovers without being mounted again", all(c.ok for c in done) and mounted() == before, done)
    time.sleep(5)       # longer than the longest delay between tries
    arrived = [c for c in ended_calls if starts().get(c.label)]
    check("3: no call that ended during the outage runs afterwards", not arrived, arrived)
    part_done(3)

    # 4. Accounts.
    counts = starts()
    good = [c.label for c in calls if c.ok]
    check("4: over the whole run, every call that succeeded ran once, and none ran twice",
          all(counts.get(label) == 1 for label in good) and max(counts.values()) == 1 and set(counts) <= {c.label for c in calls})
    check("4: the sign-in is intact: no refresh token was presented twice", events("oauth.refresh_reused") == 0
          and rows("SELECT principal_id, state FROM oauth_grants") == [("signed", "active")])
    recorded = dict(rows("SELECT principal_id, count(*) FROM audit_events WHERE kind = 'invoke.result' AND "
                         "json_extract(detail, '$.status') = 'completed' GROUP BY 1"))
    wanted = {who: sum(c.ok and (c.mount == "signed") == (who == "signed") for c in calls) for who in ("static", "signed")}
    check("4: OmniLink has a completed result for every call that succeeded, under its principal",
          all(recorded.get(who, 0) >= wanted[who] for who in wanted), (recorded, wanted))
    print(f"     for information, the audit log (judged in G8): {len(counts)} calls ran, {sum(recorded.values())} recorded completed,",
          dict(rows("SELECT json_extract(detail, '$.status'), count(*) FROM audit_events WHERE kind = 'invoke.result' GROUP BY 1")))

    # 5. Nothing stays behind.
    check("5: control, the process check sees this run", len(g2.processes(work)) >= 7, len(g2.processes(work)))
    for name, daemon in daemons.items():
        check(f"5: the {name} mcpfs exits 0 after unmounting", released(work / name, daemon) and wait(lambda: daemon.poll() is not None, 10)
              and daemon.returncode == 0, (daemon.returncode, os.listdir("/sys/fs/fuse/connections")))
    check("5: the gateway stops cleanly", stop(signal.SIGTERM)[1], gateways[-1].returncode)
    if fault == "process":
        subprocess.Popen(["sleep", "60"], env=run.env, start_new_session=True)
        wait(lambda: g2.processes(work), 5)         # its environment reads as empty for a moment after the start
    check("5: no process left", wait(lambda: not g2.processes(work), 5), g2.processes(work))
    check("5: no mount left", not g2.mounts(work), g2.mounts(work))


def main():
    fault = os.environ.pop("G5_FAULT", None) or None
    for name, path in (("G5 harness", HERE), ("G4 helpers", g4.HERE), ("G3 helpers", g3.HERE), ("G2 helpers", g2.HERE),
                       ("bridge", g2.BRIDGE), ("patched mcpfs-fusefs", MCPFS)):
        print(f"{name}, sha256 {hashlib.sha256(path.read_bytes()).hexdigest()}")
    print(f"{time.strftime('%FT%TZ', time.gmtime())}, uid {os.getuid()}, {os.uname().release}, Python {sys.version.split()[0]}")
    work, finished = Path(tempfile.mkdtemp(prefix="mcpfs-g5.")), False
    run = g2.Run(work)
    try:
        gate(run, fault)
        finished = True
    except BaseException as error:  # report whatever happened, clean up, and fail
        check("ended early", False, repr(error))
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
    print("G5 FAIL" if g2.failed or not finished else "G5 PASS")
    return 1 if g2.failed or not finished else 0


def self_test():
    """The fault must be noticed by its own check, which must pass in an unbroken run. A
    broken run has few or no restarts, and stops after the part that must notice. One by one: a second gate upsets the
    timing."""
    done = {name: subprocess.run([sys.executable, str(HERE)], env={**os.environ, "G5_FAULT": name}, text=True, timeout=400,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT) for name in ["", *FAULTS]}
    bad = 0
    for name, message in FAULTS.items():
        noticed = done[name].returncode == 1 and f"FAIL {message}: " in done[name].stdout and "G5 FAIL" in done[name].stdout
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
