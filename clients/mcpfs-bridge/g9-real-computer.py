#!/usr/bin/env python3
"""G9: a real computer, through mcpfs, the bridge, a deployed OmniLink and ContextBridge.

    g9-real-computer.py run read  --credentials FILE --device NAME --other NAME --record OUT
    g9-real-computer.py run write (the same; after write_file is granted)
    g9-real-computer.py judge --principal ID --record OUT --omnilink ROWS --contextbridge LOG --device-log LOG --client ID
    g9-real-computer.py self-test

Run ``run`` on the computer that is NAME, as an ordinary user: the principal has the
"search" profile, list_directory, read_file and get_file_info (then also write_file) of
the upstream ``cb``, and a delegation for that one computer. It makes a scratch folder of
its own, compares each answer with the folder itself, and notes every call.
``judge`` compares the notes with three logs written by others: OmniLink's audit
(ROWS: [id, kind, principal, capability, outcome, detail] of that principal, as JSON),
ContextBridge's, and the computer's own. ``self-test`` falsifies each of them.
"""
import argparse
import copy
import hashlib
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
BRIDGE = HERE.with_name("omnilink_bridge.py")
MCPFS = Path(os.environ.get("G9_MCPFS", Path.home() / "mcpfs-g3/target/release/mcpfs-fusefs"))
READ = {"cb__list_directory", "cb__read_file", "cb__get_file_info"}
TEXT = "first line\nit's \"quoted\" $(id) `id` \\ \u00e9\u2713\nlast line\n"
CHANGED = "changed by G9 $(id) \u00e9\u2713\n"
REFUSED = "Tool is not permitted"
EXPECT = {"read": 23, "write": 30}
passed = failed = 0


def check(name, good, seen=""):
    global passed, failed
    passed, failed = passed + bool(good), failed + (not good)
    print(("PASS " if good else "FAIL ") + name + ("" if good else f": {seen!r}"[:700]), flush=True)


def wait(ready, seconds):
    end = time.monotonic() + seconds
    while not (value := ready()) and time.monotonic() < end:
        time.sleep(0.1)
    return value


def state(folder):
    """Every entry with its type, mode and content."""
    return {str(p.relative_to(folder)): (oct(p.stat().st_mode), p.read_bytes().hex() if p.is_file() else None)
            for p in sorted(folder.rglob("*"))}


def run(phase, args):
    calls, mount, home = [], Path(tempfile.mkdtemp(prefix="mcpfs-g9.")), Path.home()
    scratch = Path(tempfile.mkdtemp(prefix="omnilink-g9.", dir=home))
    (scratch / "folder").mkdir()
    (scratch / "text.txt").write_text(TEXT)
    (scratch / "text.txt").chmod(0o640)
    before = state(scratch)
    env = {**{k: os.environ[k] for k in ("PATH", "HOME", "LANG") if k in os.environ},
           "MCPFS_TOOL_TIMEOUT": "360", "PYTHONDONTWRITEBYTECODE": "1"}
    log = open(mount.with_suffix(".log"), "wb")
    daemon = subprocess.Popen([str(MCPFS), "mount", "stdio://", str(mount), "--", sys.executable, str(BRIDGE), "serve",
                               "--credentials", str(args.credentials)], env=env, stdout=log, stderr=log,
                              stdin=subprocess.DEVNULL)

    def tool(name, /, **options):
        command = [str(mount / "tools" / name)]
        for key, value in options.items():
            command += [f"--{key}", value if isinstance(value, str) else json.dumps(value)]
        return subprocess.run(command, env=env, capture_output=True, text=True, timeout=90)

    def call(name, tool_name, ending, /, **arguments):
        """One call, noted with how it must end: completed, failed, device or grant."""
        done = tool("omnilink_call", name=f"cb__{tool_name}", arguments=arguments)
        calls.append({"name": name, "tool": tool_name, "ending": ending, "arguments": arguments})
        out = done.stdout + done.stderr
        if ending == "completed":
            check(f"{name}: exit 0", done.returncode == 0 and not done.stderr, (done.returncode, out))
            try:
                return json.loads(done.stdout)
            except ValueError:
                return {}
        check(f"{name}: nonzero exit", done.returncode != 0, (done.returncode, out))
        return out

    try:
        check("0: the mount is up", wait(lambda: os.path.ismount(mount), 30),
              Path(log.name).read_text(errors="replace")[-600:])
        listed = {p.name for p in (mount / "tools").iterdir()}
        check("0: it holds only OmniLink's two tools", listed == {"omnilink_search", "omnilink_call"}, listed)
        found = tool("omnilink_search", limit=25)
        names = {t["name"] for t in json.loads(found.stdout)["tools"]} if found.returncode == 0 else found.stderr
        granted = READ | ({"cb__write_file"} if phase == "write" else set())
        check("1: search finds exactly the granted tools", names == granted, names)

        device, text, folder = args.device, str(scratch / "text.txt"), str(scratch)
        got = call("2: list the folder", "list_directory", "completed", device=device, path=folder)
        entries = {(e["path"], e["type"], e["size"] if e["type"] == "file" else None) for e in got.get("entries", [])}
        check("2: the same entries as on the computer",
              entries == {("text.txt", "file", len(TEXT.encode())), ("folder", "directory", None)}, got)
        got = call("2: read the file", "read_file", "completed", device=device, path=text)
        check("2: the same content as on the computer", got.get("content") == TEXT == (scratch / "text.txt").read_text(), got)
        got = call("2: the file's details", "get_file_info", "completed", device=device, path=text)
        check("2: the same size and permissions as on the computer",
              (got.get("size"), got.get("permissions")) == (len(TEXT.encode()), "-rw-r-----"), got)
        out = call("3: a file that does not exist", "read_file", "failed", device=device, path=str(scratch / "none.txt"))
        check("3: the computer's own error", "No such file" in out, out)

        if phase == "read":
            out = call("4: a write without a grant", "write_file", "grant", device=device, path=text, content="no")
            check("4: a write without a grant: refused", REFUSED in out, out)
        out = call("4: a command", "run_command", "grant", device=device, command=f"touch {scratch}/ran")
        check("4: a command: refused", REFUSED in out, out)
        for name, where in (("4: another computer", {"device": args.other}), ("4: no computer named", {})):
            out = call(name, "read_file", "device", path=text, **where)
            check(f"{name}: nothing of the file comes back", "first line" not in out, out)
        check("4: the folder is unchanged", state(scratch) == before, state(scratch))

        if phase == "write":
            call("5: another computer, a write", "write_file", "device", device=args.other, path=text, content="no")
            check("5: another computer, a write: unchanged here", state(scratch) == before, state(scratch))
            got = call("5: the write", "write_file", "completed", device=device, path=text, content=CHANGED)
            check("5: reported as a change of an existing file",
                  (got.get("created"), got.get("bytes_written")) == (False, len(CHANGED.encode())), got)
            want = {**before, "text.txt": (before["text.txt"][0], CHANGED.encode().hex())}
            check("5: the computer has exactly that change", state(scratch) == want, state(scratch))
            got = call("5: read it back", "read_file", "completed", device=device, path=text)
            check("5: the new content", got.get("content") == CHANGED, got)
            call("5: the reversal", "write_file", "completed", device=device, path=text, content=TEXT)
            check("5: everything is as before", state(scratch) == before, state(scratch))
    except BaseException as error:
        check("ended early", False, repr(error))
    finally:
        subprocess.run(["fusermount3", "-u", str(mount)], check=False)
        if wait(lambda: daemon.poll() is not None, 10) is None or daemon.returncode is None:
            daemon.send_signal(signal.SIGKILL)
        daemon.wait()
        check("6: mcpfs ends with the mount", daemon.returncode == 0 and not os.path.ismount(mount), daemon.returncode)
        log.close()
        text = Path(log.name).read_text(errors="replace")
        tokens = [v for k, v in json.loads(Path(args.credentials).read_text()).items() if k.endswith("_token") and v]
        check("6: no token in the mount's log", tokens and not any(t in text for t in tokens))
        if failed:
            print(f"--- mount log\n{text[-800:]}")
        Path(log.name).unlink()
        mount.rmdir()
        shutil.rmtree(scratch)
    Path(args.record).write_text(json.dumps({"phase": phase, "device": args.device, "scratch": str(scratch),
                                             "calls": calls}, indent=1))
    if not failed:
        check("6: every check ran", passed == EXPECT[phase] - 1, f"{passed + 1} of {EXPECT[phase]}")


def problems(record, principal, rows, bridge, computer, client):
    """What the logs say that the notes do not, or the reverse. Empty if they agree."""
    found, scratch, device = [], record["scratch"], record["device"]
    reached = [c for c in record["calls"] if c["ending"] in ("completed", "failed")]

    # OmniLink's audit: this principal's calls, each with its own request id, in order.
    requests = {}
    for _, kind, who, capability, outcome, detail in rows:
        if who != principal:
            found.append(f"OmniLink: a record of {who}")
        requests.setdefault(detail.get("request_id"), []).append(
            (kind, capability, outcome or detail.get("status"), detail.get("operation")))
    if len(requests) != len(record["calls"]):
        found.append(f"OmniLink: {len(requests)} calls for {len(record['calls'])} made")
    for call, seen in zip(record["calls"], requests.values()):
        capability = f"mcp:cb/{call['tool']}"
        ask = ("invoke.authorize", capability, "allow", "invoke.unary")
        send = ("invoke.authorize", capability, "allow", "dispatch")
        if call["ending"] in ("completed", "failed"):
            good = seen == [ask, send, ("invoke.result", capability, call["ending"], None)]
        elif call["ending"] == "grant":
            good = seen == [("invoke.authorize", capability, "deny", "invoke.unary")]
        else:                                    # refused for its device: authorized, one ending, never completed
            ends = [s for s in seen if s not in (ask, send)]
            good = ask in seen and len(ends) == 1 and ends[0][:2] in (("invoke.result", capability), ("invoke.denied", capability)) \
                and ends[0][2] in ("failed", None)
        if not good:
            found.append(f"OmniLink: {call['name']}: {seen}")

    # ContextBridge and the computer: only the calls OmniLink sent, in order, each once.
    def requested(log):
        return [r for r in log if r.get("event") == "requested" and
                (scratch in str(r.get("path", "")) or scratch in str(r.get("command", "")))]

    ids = {}
    for name, log in (("ContextBridge", bridge), ("the computer", computer)):
        asked = requested(log)
        if [(r["tool"], r.get("path")) for r in asked] != [(c["tool"], c["arguments"]["path"]) for c in reached]:
            found.append(f"{name}: received {[(r['tool'], r.get('path')) for r in asked]}")
        ids[name] = [r["request_id"] for r in asked]
        for call, request in zip(reached, asked):
            mine = [r for r in log if r.get("request_id") == request["request_id"]]
            ends = [r["event"] for r in mine if r["event"] not in ("requested", "started")]
            if ends != [call["ending"]]:
                found.append(f"{name}: {call['name']}: ended {ends}")
            if name == "ContextBridge" and {r["client"] for r in mine if "client" in r} != {client}:
                found.append(f"{name}: {call['name']}: another client")
            if name == "ContextBridge" and request.get("device") != device:
                found.append(f"{name}: {call['name']}: device {request.get('device')}")
            if call["tool"] == "write_file":
                digest = hashlib.sha256(call["arguments"]["content"].encode()).hexdigest()
                if not digest.startswith(request.get("content_sha256") or "-"):
                    found.append(f"{name}: {call['name']}: other content")
    if ids["ContextBridge"] != ids["the computer"]:
        found.append("ContextBridge and the computer: different request ids")
    return found


def lines(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]


def judge(args):
    record = json.loads(Path(args.record).read_text())
    seen = problems(record, args.principal, json.loads(Path(args.omnilink).read_text()), lines(args.contextbridge),
                    lines(args.device_log), args.client)
    check(f"7: OmniLink, ContextBridge and the computer agree on all {len(record['calls'])} calls",
          record["calls"] and not seen, seen)


def self_test():
    """A made-up record that agrees, then one falsified thing at a time."""
    path, make = "/home/u/omnilink-g9.x/text.txt", []
    for tool, ending in (("read_file", "completed"), ("read_file", "failed"), ("run_command", "grant"),
                         ("read_file", "device"), ("write_file", "completed")):
        make.append({"name": f"{tool} {ending}", "tool": tool, "ending": ending,
                     "arguments": {"path": path, **({"content": "x"} if tool == "write_file" else {})}})
    record, rows, bridge, computer = {"scratch": "/home/u/omnilink-g9.x", "device": "pc", "calls": make}, [], [], []
    for n, call in enumerate(make):
        cap, tag = f"mcp:cb/{call['tool']}", {"request_id": f"o{n}"}
        rows.append([len(rows), "invoke.authorize", "p", cap, "deny" if call["ending"] == "grant" else "allow",
                     {**tag, "operation": "invoke.unary"}])
        if call["ending"] == "grant":
            continue
        rows.append([len(rows), "invoke.authorize", "p", cap, "allow", {**tag, "operation": "dispatch"}])
        rows.append([len(rows), "invoke.result", "p", cap, None,
                     {**tag, "status": "failed" if call["ending"] == "device" else call["ending"]}])
        if call["ending"] == "device":
            continue
        more = {"content_sha256": hashlib.sha256(b"x").hexdigest()[:16]} if call["tool"] == "write_file" else {}
        for log, who in ((bridge, {"client": "c"}), (computer, {"client": "gateway"})):
            base = {"request_id": f"r{n}", "tool": call["tool"], "device": "pc"}
            log.append({**base, "event": "requested", "path": path, **more})
            log.append({**base, **who, "event": "started", "path": path})
            log.append({**base, **who, "event": call["ending"]})
    whole = {"record": record, "principal": "p", "rows": rows, "bridge": bridge, "computer": computer, "client": "c"}
    check("self-test: a true record agrees", not problems(**whole), problems(**whole))
    faults = {
        "a call by another principal": lambda w: w["rows"][0].__setitem__(2, "q"),
        "a missing result": lambda w: w["rows"].pop(2),
        "a failure recorded as completed": lambda w: w["rows"][5][5].update(status="completed"),
        "a refused device recorded as completed": lambda w: w["rows"][9][5].update(status="completed"),
        "a refused command that was allowed": lambda w: w["rows"][6].__setitem__(4, "allow"),
        "a call OmniLink did not record": lambda w: w["record"]["calls"].pop(),
        "a call that ran twice": lambda w: w["computer"].extend(
            [{**r, "request_id": "again"} for r in w["computer"][:3]]),
        "a refused command that ran": lambda w: w["computer"].append(
            {"event": "requested", "request_id": "z", "tool": "run_command", "command": "touch /home/u/omnilink-g9.x/ran"}),
        "a call the computer never got": lambda w: w["computer"].__delitem__(slice(0, 3)),
        "another client": lambda w: w["bridge"][1].update(client="d"),
        "another device": lambda w: w["bridge"][0].update(device="other"),
        "other content": lambda w: w["computer"][-3].update(content_sha256="0" * 16),
        "different request ids": lambda w: [r.update(request_id="new") for r in w["computer"][:3]]}
    for name, spoil in faults.items():
        spoiled = copy.deepcopy(whole)
        spoil(spoiled)
        check(f"self-test: {name} is noticed", problems(**spoiled))


def main():
    parser = argparse.ArgumentParser()
    modes = parser.add_subparsers(dest="mode", required=True)
    runs = modes.add_parser("run")
    runs.add_argument("phase", choices=EXPECT)
    for name in ("--credentials", "--device", "--other", "--record"):
        runs.add_argument(name, required=True)
    judges = modes.add_parser("judge")
    for name in ("--principal", "--record", "--omnilink", "--contextbridge", "--device-log", "--client"):
        judges.add_argument(name, required=True)
    modes.add_parser("self-test")
    args = parser.parse_args()
    print(f"G9 harness, sha256 {hashlib.sha256(HERE.read_bytes()).hexdigest()}, {args.mode} {getattr(args, 'phase', '')}")
    print(f"{time.strftime('%FT%TZ', time.gmtime())}, uid {os.getuid()}, Python {sys.version.split()[0]}")
    if args.mode == "run":
        print(f"mcpfs-fusefs sha256 {hashlib.sha256(MCPFS.read_bytes()).hexdigest()}")
        run(args.phase, args)
    else:
        judge(args) if args.mode == "judge" else self_test()
    print(f"{passed} passed, {failed} failed")
    return 1 if failed or not passed else 0


if __name__ == "__main__":
    sys.exit(main())
