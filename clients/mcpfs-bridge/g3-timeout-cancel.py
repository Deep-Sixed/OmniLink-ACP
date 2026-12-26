#!/usr/bin/env python3
"""G3: the tool call limit, and cancellation, through mcpfs, the bridge and a local gateway.

    python g3-timeout-cancel.py              the gate: exits 0 only if every check ran and passed
    python g3-timeout-cancel.py --self-test  breaks the gate in nine ways; each must be noticed

Set-up as for G2, whose helpers this uses. Besides the G1 build, it needs mcpfs at the same
commit with mcpfs-tool-timeout.patch, then mcpfs-interrupt.patch, and nothing else, in
~/mcpfs-g3/src, built to
~/mcpfs-g3/target. The upstream's one tool only waits, and notes when a call starts,
finishes or is cancelled.
"""
import concurrent.futures
import hashlib
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve()
_spec = importlib.util.spec_from_file_location("g2", HERE.with_name("g2-read-only.py"))
g2 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(g2)
check, wait = g2.check, g2.wait

PIN = "48b359f59fb58b7d679594d42dadaa205fd2e62c"
PATCHES = [HERE.with_name("mcpfs-tool-timeout.patch"), HERE.with_name("mcpfs-interrupt.patch")]
STOCK = g2.MCPFS
SOURCE = Path.home() / "mcpfs-g3/src"
PATCHED = Path.home() / "mcpfs-g3/target/release/mcpfs-fusefs"
SETTING = "MCPFS_TOOL_TIMEOUT"
LIMIT = 12
SOON = 2.0        # seconds within which a cancellation must take effect
# OmniLink starts a stdio upstream anew for every call, which takes a second or more here.
# Calls that must finish leave room for it; a quick one must still beat the shortest limit.
QUICK = 4.0
INVALID = ["", "0", "-1", "+5", " 5", "5s", "1.5", "86401", "99999999999999999999"]
FAULTS = {
    "limit": "2: with the setting, a longer call stops at the limit",
    "patch": "2: with the setting, a call of 7 s finishes",
    "accept": "1: '0' is refused",
    "process": "7: no process left",
    "abort": "ended early",
    "blocking": "3: SIGKILL: the command ends within 2 s",
    "bystander": "3: a call beside the interrupted ones gives its result",
    "replay": "6: every call reached the upstream exactly once",
    "invented": "4: every result is the right one, and of a call the upstream finished",
}
EXPECT = 57
CALLS = 47

UPSTREAM = '''
import asyncio, json, sys, time
from fastmcp import FastMCP

server = FastMCP("clock")

def note(event, label):
    with open(sys.argv[1], "a") as trace:
        trace.write(json.dumps([time.time(), event, label]) + "\\n")

@server.tool(annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
async def pause(seconds: float, label: str) -> str:
    "Wait, then answer."
    note("start", label)
    try:
        await asyncio.sleep(seconds)
    except asyncio.CancelledError:
        note("cancelled", label)
        raise
    note("done", label)
    return label

server.run(show_banner=False)
'''


def CALL(binary):
    """What a mounted command execs."""
    return [str(binary), "invoke"]


def gate(run, fault):
    from omnilink.auth import hash_token, new_token
    work = run.work

    def part_done(number):
        """A run broken on purpose need not go on once the check that must notice has run."""
        if FAULTS.get(fault, "").startswith(f"{number}: ") or (fault == "abort" and number == 2):
            raise SystemExit(0)

    # 0. Set-up.
    head = subprocess.run(["git", "-C", SOURCE, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    index = {**os.environ, "GIT_INDEX_FILE": str(work / "index")}
    for step in (["read-tree", "HEAD"], ["apply", "--cached", *PATCHES]):
        subprocess.run(["git", "-C", SOURCE, *step], env=index, check=True)
    other = subprocess.run(["git", "-C", SOURCE, "status", "--porcelain"], env=index, capture_output=True, text=True).stdout
    other = [line for line in other.splitlines() if line[1] != " "]
    check("0: the patched source is the pin and the two patches, nothing else", head == PIN and not other, (head, other))
    server = work / "upstream.py"
    server.write_text(UPSTREAM)
    trace = work / "upstream.trace"
    run.tokens["agent"] = new_token()
    config = run.private("gateway.json", json.dumps({
        "clients": [{"id": "agent", "token_sha256": hash_token(run.tokens["agent"]), "allow": ["mcp:clock/pause"],
                     "profile": "search"}],
        "servers": [{"namespace": "clock", "transport": "stdio", "sandbox": False, "command": sys.executable,
                     "args": [str(server), str(trace)]}]}))
    port, admin = g2.free_port(), g2.free_port()
    gateway = run.spawn("gateway", sys.executable, "-m", "omnilink.cli", "--config", config,
                        "--database", work / "gateway.db", "--port", port, "--admin-port", admin)

    def up():
        with g2.socket.socket() as s:
            return gateway.poll() is not None or s.connect_ex(("127.0.0.1", port)) == 0
    check("0: the test gateway starts", wait(up, 30) and gateway.poll() is None)
    addresses = g2.listening(gateway.pid)
    check("0: it listens on loopback only", addresses == {"0100007F"}, addresses)
    token = run.private("agent.token", run.tokens["agent"])

    def command(binary, place):
        return [str(c) for c in (binary, "mount", "stdio://", place, "--", sys.executable, g2.BRIDGE, "serve",
                                 "--token-file", token, "--url", f"http://127.0.0.1:{port}/mcp")]
    daemons = {}
    limited = LIMIT + 4 if fault == "limit" else LIMIT
    plain = run.env
    for name, binary, setting in (("stock", STOCK, None), ("unset", PATCHED, None),
                                  ("limited", STOCK if fault == "patch" else PATCHED, str(limited)),
                                  ("crash", PATCHED, str(LIMIT))):
        (work / name).mkdir()
        run.env = plain if setting is None else {**plain, SETTING: setting}
        daemons[name] = run.spawn(f"{name}-mount", *command(binary, work / name))
        check(f"0: the {name} mount is up", wait(lambda: os.path.ismount(work / name), 20),
              (work / f"{name}-mount.log").read_text()[-500:])
    run.env = plain

    # 1. The setting is refused if invalid: no mount, a nonzero exit, and a reason.
    (work / "refused").mkdir()
    for value in INVALID:
        used = "9" if fault == "accept" and value == "0" else value
        child = subprocess.Popen(command(PATCHED, work / "refused"), env={**plain, SETTING: used}, text=True,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        run.children.append(child)
        wait(lambda: child.poll() is not None or os.path.ismount(work / "refused"), 10)
        mounted = os.path.ismount(work / "refused")
        if mounted:
            subprocess.run(["fusermount3", "-u", work / "refused"], check=False)
        out = child.communicate(timeout=10)[0]
        check(f"1: {value!r} is refused", child.returncode not in (0, None) and not mounted and SETTING in out,
              (child.returncode, mounted, out))

    def events(label):
        rows = [json.loads(line) for line in trace.read_text().splitlines()] if trace.exists() else []
        return {event: at for at, event, name in rows if name == label}, \
            [event for _, event, name in rows if name == label]

    def pause(mount, seconds, label, helper=()):
        """Run the mounted command, or the given mcpfs binary on it as the command does."""
        script, arguments = str(work / mount / "tools/omnilink_call"), {"seconds": seconds, "label": label}
        command = [*helper, script, json.dumps({"name": "clock__pause", "arguments": arguments})] if helper else \
            [script, "--name", "clock__pause", "--arguments", json.dumps(arguments)]
        return subprocess.Popen(command, env=plain, text=True,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True)

    def timed(mount, seconds, label, helper=()):
        began = time.time()
        child = pause(mount, seconds, label, helper)
        out, err = child.communicate(timeout=45)
        return child.returncode, out + err, time.time() - began, time.time()

    part_done(1)

    # 2. The limit. The calls run at the same time, on their own mounts.
    timed("limited", 0.1, "warm-up")
    with concurrent.futures.ThreadPoolExecutor() as pool:
        jobs = {label: pool.submit(timed, mount, seconds, label) for label, mount, seconds in (
            ("stock-short", "stock", 1), ("stock-long", "stock", 20), ("unset-short", "unset", 1),
            ("unset-long", "unset", 20), ("limited-short", "limited", 7), ("limited-long", "limited", 25))}
        time.sleep(1.5)
        code, out, took, _ = timed("limited", 0.1, "beside")
        check("2: a short call is not held up by long ones", code == 0 and took < QUICK, (code, took, out))
        done = {label: job.result() for label, job in jobs.items()}
    code, out, took, _ = done["limited-short"]
    check("2: with the setting, a call of 7 s finishes", code == 0 and json.loads(out) == {"result": "limited-short"}
          and 7 <= took < LIMIT, (code, took, out))
    for label, limit, name in (("limited-long", LIMIT, "2: with the setting, a longer call"),
                               ("unset-long", 5, "2: without it, a longer call"), ("stock-long", 5, "2: in stock mcpfs, a longer call")):
        code, out, took, ended = done[label]
        check(f"{name} stops at the limit" + ("" if label == "limited-long" else " of 5 s"),
              code not in (0, None) and "timeout" in out and limit <= took < limit + 1.5, (code, took, out))
        wait(lambda: "cancelled" in events(label)[0], SOON)
        at, order = events(label)
        check(f"{name}: the upstream gets the cancellation, once", order == ["start", "cancelled"]
              and at["cancelled"] - ended < SOON, (order, at, ended))
    check("2: without it, a call of 1 s finishes as in stock mcpfs", done["unset-short"][0] == 0 == done["stock-short"][0]
          and "unset-short" in done["unset-short"][1] and "stock-short" in done["stock-short"][1],
          (done["unset-short"], done["stock-short"]))
    check("2: without it, the error is that of stock mcpfs", done["unset-long"][:2] == done["stock-long"][:2],
          (done["unset-long"], done["stock-long"]))

    part_done(2)

    # 3. The caller gives up first: Ctrl-C, or an agent that kills its command. The call
    # would finish inside the limit, so the limit cannot be what cancels it.
    names = {signal.SIGINT: "Ctrl-C (SIGINT)", signal.SIGTERM: "SIGTERM", signal.SIGKILL: "SIGKILL"}

    def interrupted(number, send=os.killpg, how=""):
        label = f"interrupted-{number.name}{how}"
        child = pause("limited", 6, label, CALL(STOCK) if fault == "blocking" else ())
        started = wait(lambda: "start" in events(label)[0], 5)
        time.sleep(0.5)
        sent = time.time()
        send(child.pid, number)
        try:
            child.wait(SOON)
            took = time.time() - sent
        except subprocess.TimeoutExpired:
            took = None
        child.communicate(timeout=20)
        wait(lambda: len(events(label)[1]) > 1, 8)
        return started, took, sent, *events(label)
    beside = pause("limited", 7, "bystander")
    with concurrent.futures.ThreadPoolExecutor() as pool:
        alone = pool.submit(interrupted, signal.SIGKILL, os.kill, "-alone")
        outcomes = list(pool.map(interrupted, names))
        alone = alone.result()
    if fault == "bystander":
        beside.kill()
    for number, (started, took, sent, at, order) in zip(names, outcomes):
        name = names[number]
        check(f"3: {name}: control, the call was running", started, order)
        check(f"3: {name}: the command ends within {SOON:.0f} s", took is not None, "still running")
        check(f"3: {name}: the upstream gets the cancellation within {SOON:.0f} s",
              order == ["start", "cancelled"] and at["cancelled"] - sent < SOON, (order, at, sent))

    started, took, sent, at, order = alone
    check("3: SIGKILL to the command's process alone does the same", started and took is not None
          and order == ["start", "cancelled"] and at["cancelled"] - sent < SOON, (took, order, at, sent))
    out, err = beside.communicate(timeout=30)
    check("3: a call beside the interrupted ones gives its result", beside.returncode == 0
          and json.loads(out) == {"result": "bystander"} and events("bystander")[1] == ["start", "done"],
          (beside.returncode, out, err, events("bystander")))

    part_done(3)

    # 4. The interruption races with the end of the call. How long an answer takes to come
    # back differs between machines, so it is measured, and the signals are spread around it.
    def undisturbed(number):
        label = f"measure-{number}"
        ended = timed("limited", 0.5, label)[3]
        return ended - events(label)[0]["done"]
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        back = max(pool.map(undisturbed, range(4)))
    first, last = 0.35, 0.5 + 1.5 * back + 0.1
    print(f"     answers take up to {back:.2f} s to come back; signals {first:.2f} to {last:.2f} s after the start")

    def raced(number):
        label = f"race-{number}"
        child = pause("limited", 0.5, label)
        wait(lambda: "start" in events(label)[0], 10)
        time.sleep(max(0, events(label)[0]["start"] + first + (last - first) * number / 23 - time.time()))
        child.send_signal(list(names)[number % 3])
        out, err = child.communicate(timeout=20)
        wait(lambda: len(events(label)[1]) > 1, 5)
        return label, child.returncode, out, err, events(label)[1]
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        races = list(pool.map(raced, range(24)))
    if fault == "invented":
        races[0] = (races[0][0], 0, '{"result": "race-0"}', "", ["start", "cancelled"])
    finished = [race for race in races if race[1] == 0]
    ends = [race[4][-1] for race in races]
    print(f"     {len(finished)} of {len(races)} commands beat the signal; {ends.count('done')} calls finished upstream")
    check("4: control, some finished first and some did not", 0 < len(finished) < len(races)
          and 0 < ends.count("done") < len(races), races)
    check("4: every call ended upstream once, finished or cancelled",
          all(race[4] in (["start", "done"], ["start", "cancelled"]) for race in races), races)
    check("4: every result is the right one, and of a call the upstream finished",
          all(json.loads(race[2]) == {"result": race[0]} and race[4][-1] == "done" for race in finished), finished)
    lost = [race for race in races if race[1] != 0]
    check("4: a command that did not finish dies of the signal, and reports nothing it does not know",
          all(race[1] in [-number for number in names] and not race[3]
              and (not race[2] or json.loads(race[2]) == {"result": race[0]} and race[4][-1] == "done") for race in lost), lost)

    part_done(4)

    # 5. mcpfs itself dies during a call: the outcome is unknown, and is not made up.
    child = pause("crash", 3, "crash")
    wait(lambda: "start" in events("crash")[0], 10)
    daemons["crash"].kill()
    out, err = child.communicate(timeout=20)
    check("5: if mcpfs dies, the command fails and gives no result", child.returncode == 1 and not out and err,
          (child.returncode, out, err))
    subprocess.run(["fusermount3", "-uz", work / "crash"], check=False)
    del daemons["crash"]

    # 6. Old and new mcpfs work together, and the mounts are none the worse.
    for name, helper, mount in (("old helper, new daemon", STOCK, "limited"), ("new helper, old daemon", PATCHED, "stock")):
        code, out, took, _ = timed(mount, 0.1, name, CALL(helper))
        check(f"6: {name}: the call finishes", code == 0 and json.loads(out) == {"result": name}, (code, out))
    for mount in daemons:
        code, out, took, _ = timed(mount, 0.1, f"after-{mount}")
        check(f"6: the {mount} mount still works", code == 0 and took < QUICK, (code, took, out))
    if fault == "replay":
        timed("limited", 0.1, "after-limited")
    time.sleep(3)       # a replay would have shown up by now
    labels = {json.loads(line)[2] for line in trace.read_text().splitlines()}
    twice = [label for label in labels if events(label)[1].count("start") != 1]
    check("6: every call reached the upstream exactly once", len(labels) == CALLS and not twice, (sorted(labels), twice))
    with g2.sqlite3.connect(f"file:{work}/gateway.db?mode=ro", uri=True) as db:
        counts = {kind: n for kind, n in db.execute(
            "SELECT kind || coalesce(' ' || json_extract(detail, '$.status'), ''), count(*) FROM audit_events "
            "WHERE kind LIKE 'invoke.%' GROUP BY 1")}
    done = sum("done" in events(label)[0] for label in labels)
    check("6: OmniLink authorized each call once, in its usual two steps", counts.get("invoke.authorize") == 2 * CALLS, counts)
    check("6: OmniLink records no cancelled call as completed", counts.get("invoke.result completed", 0) <= done, (counts, done))
    print("     for information, the audit log (judged in G8):", counts, "of", len(labels), "calls,", done, "finished")

    # 7. Nothing stays behind.
    check("7: control, the process check sees this run", len(g2.processes(work)) >= 7, len(g2.processes(work)))
    for name, daemon in daemons.items():
        subprocess.run(["fusermount3", "-u", work / name], check=False)
        check(f"7: the {name} mcpfs exits 0 after unmounting", wait(lambda: daemon.poll() is not None, 10)
              and daemon.returncode == 0, daemon.returncode)
    gateway.send_signal(signal.SIGTERM)
    check("7: the gateway stops cleanly", wait(lambda: gateway.poll() is not None, 20) and gateway.returncode in (0, -15),
          gateway.returncode)
    if fault == "process":
        subprocess.Popen(["sleep", "60"], env=run.env, start_new_session=True)
        wait(lambda: g2.processes(work), 5)         # its environment reads as empty for a moment after the start
    check("7: no process left", wait(lambda: not g2.processes(work), 5), g2.processes(work))
    check("7: no mount left", not g2.mounts(work), g2.mounts(work))


def main():
    fault = os.environ.pop("G3_FAULT", None)
    for name, path in (("G3 harness", HERE), ("G2 helpers", g2.HERE), *(("patch", path) for path in PATCHES), ("bridge", g2.BRIDGE),
                       ("stock mcpfs-fusefs", STOCK), ("patched mcpfs-fusefs", PATCHED)):
        print(f"{name}, sha256 {hashlib.sha256(path.read_bytes()).hexdigest()}")
    print(f"{time.strftime('%FT%TZ', time.gmtime())}, uid {os.getuid()}, {os.uname().release}, Python {sys.version.split()[0]}")
    os.environ.pop(SETTING, None)
    work, finished = Path(tempfile.mkdtemp(prefix="mcpfs-g3.")), False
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
        check("7: every check ran", ran == EXPECT, f"{ran} of {EXPECT}")
    print(f"{g2.passed} passed, {g2.failed} failed")
    print("G3 FAIL" if g2.failed or not finished else "G3 PASS")
    return 1 if g2.failed or not finished else 0


def self_test():
    """The fault must be noticed by its own check, which must pass in an unbroken run."""
    def run(name):
        return subprocess.run([sys.executable, str(HERE)], env={**os.environ, "G3_FAULT": name}, text=True, timeout=200,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    done = {name: run(name) for name in ["", *FAULTS]}      # one by one: a second gate upsets the timing checks
    bad = 0
    for name, message in FAULTS.items():
        noticed = done[name].returncode == 1 and f"FAIL {message}: " in done[name].stdout and "G3 FAIL" in done[name].stdout
        clean = f"FAIL {message}" not in done[""].stdout
        bad += not (noticed and clean)
        print(f"{'PASS' if noticed and clean else 'FAIL'} {name}: exit {done[name].returncode}, FAIL {message}"
              + ("" if noticed else " (not noticed)") + ("" if clean else " (fails in the unbroken run too)"))
    print("SELF-TEST FAIL" if bad else "SELF-TEST PASS")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(self_test() if sys.argv[1:] == ["--self-test"] else main())
