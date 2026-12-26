#!/usr/bin/env python3
"""G4: OAuth through mcpfs and the bridge, against a local gateway: sign-in, expiry, shared
credentials, revocation.

    python g4-oauth.py              the gate: exits 0 only if every check ran and passed
    python g4-oauth.py --self-test  breaks the gate in seven ways; each must be noticed

Set-up as for G2 and G3, whose helpers and patched mcpfs this uses. The gateway, its
administrator, principals and tokens are made for the run. The browser is Windows' own
curl.exe, so that both the approval page and the final redirect cross from Windows to
WSL as they do for a person. Elsewhere plain curl stands in, and the gate cannot pass.
Access tokens live 60 seconds, the least OmniLink allows, and one is left to expire.
"""
import concurrent.futures
import fcntl
import hashlib
import html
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
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx

HERE = Path(__file__).resolve()


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


g3 = load("g3", HERE.with_name("g3-timeout-cancel.py"))
bridge = load("bridge", HERE.with_name("omnilink_bridge.py"))
g2 = g3.g2
check, wait = g2.check, g2.wait

MCPFS = g3.PATCHED
CURL = Path("/mnt/c/Windows/System32/curl.exe")
ACCESS_SECONDS = 60
PASSPHRASE = "a passphrase for this test run only"
TOKEN = re.compile(rb"om[a-z]{2}_[A-Za-z0-9_-]{20,}")
AGAIN = "run login again"
ROUNDS = 8
REFUSED = 7         # curl's exit code when nothing accepts the connection
UNSTARTED = "UtilAcceptVsock"        # in WSL's own message when it could not start a Windows program
FAULTS = {
    "principal": "1: the mount has the tools of the principal chosen, and no others",
    "lock": "2: two bridges, one sign-in: each round refreshes once",
    "expiry": "4: control, the gateway refuses the old access token",
    "revoke": "5: after the grant is revoked, a call fails and says to sign in again",
    "leak": "6: no token in any argument, environment, log or database",
    "process": "7: no process left",
    "abort": "ended early",
}
EXPECT = 47

UPSTREAM = '''
import json, sys
from fastmcp import FastMCP

server = FastMCP("notes")
HINTS = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}

def note(label):
    with open(sys.argv[1], "a") as trace:
        trace.write(json.dumps(label) + "\\n")
    return label

@server.tool(annotations=HINTS)
def echo(label: str) -> str:
    "Return the label."
    return note(label)

@server.tool(annotations=HINTS)
def solo_only(label: str) -> str:
    "Granted to one principal."
    return note(label)

server.run(show_banner=False)
'''
GRANTS = {"solo": ["echo", "solo_only"], "pair": ["echo"]}


class Browser:
    """A browser reduced to what sign-in needs: it follows links and submits the forms."""

    def __init__(self):
        self.curl = str(CURL) if CURL.exists() else "curl"

    def open(self, url, form=None):
        # The form goes through stdin: a passphrase is not an argument here either.
        extra = [] if form is None else ["-H", "Origin: " + "{0.scheme}://{0.netloc}".format(urlsplit(url)), "--data-binary", "@-"]
        # Windows reaches a port newly opened in WSL only after about half a second. A person is
        # slower than that; this browser reloads. A refused connection has delivered nothing.
        until, starts = time.monotonic() + 5, 0
        while True:
            done = subprocess.run([self.curl, "-sS", "-i", "-m", "20", "--noproxy", "*", *extra, url], capture_output=True,
                                  text=True, input="" if form is None else urlencode(form), timeout=30)
            # Now and then WSL fails to start a Windows program at all; then nothing was sent.
            if done.returncode and not done.stdout and UNSTARTED in done.stderr and starts < 3:
                starts += 1
                print(f"INFO WSL did not start the browser, starting it again: {done.stderr.strip()}", flush=True)
                until = time.monotonic() + 5
                continue
            if done.returncode != REFUSED or time.monotonic() > until:
                break
            time.sleep(0.1)
        head, _, body = done.stdout.replace("\r\n", "\n").partition("\n\n")
        status = int(head.split()[1]) if head.startswith("HTTP/") else 0
        location = re.search(r"(?im)^location: (.*)$", head)
        # OmniLink hands the answer to the client with a page that forwards, not with a redirect.
        forward = re.search(r'<meta http-equiv="refresh" content="0;url=([^"]*)">', body)
        end = location[1].strip() if location else html.unescape(forward[1]) if forward else None
        if not status:
            raise RuntimeError(f"the browser got no answer: exit {done.returncode}, {done.stderr.strip()[-300:]}")
        return status, end, body


def hidden(page, name):
    return html.unescape(re.search(rf'name="{name}" value="([^"]*)"', page)[1])


def gate(run, fault):
    from omnilink.core.logins import totp, totp_step
    work, browser = run.work, Browser()

    def part_done(number):
        if FAULTS.get(fault, "").startswith(f"{number}: ") or (fault == "abort" and number == 1):
            raise SystemExit(0)

    # 0. Set-up.
    check("0: the browser is a Windows program, outside WSL", browser.curl == str(CURL), browser.curl)
    (work / "upstream.py").write_text(UPSTREAM)
    trace = work / "upstream.trace"
    config = run.private("gateway.json", json.dumps({
        "clients": [{"id": who, "token_sha256": hashlib.sha256(os.urandom(32)).hexdigest(), "profile": "search",
                     "allow": [f"mcp:notes/{tool}" for tool in tools]} for who, tools in GRANTS.items()],
        "servers": [{"namespace": "notes", "transport": "stdio", "sandbox": False, "command": sys.executable,
                     "args": [str(work / "upstream.py"), str(trace)]}]}))
    database = work / "gateway.db"

    def admin(*command, given=None):
        done = subprocess.run([sys.executable, "-m", "omnilink.admin", "--database", database, *command], env=run.env,
                              input=given, capture_output=True, text=True, timeout=30)
        return done.stdout if done.returncode == 0 else check(f"0: {command[0]}", False, done.stderr)
    root = re.search(r"om[a-z]{2}_\S+", admin("create-admin", "root", "--role", "admin"))[0]
    secret = re.search(r"\b[A-Z2-7]{32}\b", admin("set-admin-login", "root", "--passphrase-stdin", given=PASSPHRASE + "\n"))[0]
    port, admin_port, oauth = g2.free_port(), g2.free_port(), g2.free_port()
    url = f"http://127.0.0.1:{oauth}/mcp"
    gateway = run.spawn("gateway", sys.executable, "-m", "omnilink.cli", "--config", config, "--database", database,
                        "--port", port, "--admin-port", admin_port, "--oauth-port", oauth,
                        "--oauth-access-seconds", 3600 if fault == "expiry" else ACCESS_SECONDS)

    def up():
        with g2.socket.socket() as s:
            return gateway.poll() is not None or s.connect_ex(("127.0.0.1", oauth)) == 0
    check("0: the test gateway starts", wait(up, 30) and gateway.poll() is None, (work / "gateway.log").read_text()[-500:])
    check("0: it listens on loopback only", g2.listening(gateway.pid) == {"0100007F"}, g2.listening(gateway.pid))

    def rows(query, *values):
        with sqlite3.connect(f"file:{database}?mode=ro", uri=True) as db:
            return db.execute(query, values).fetchall()

    def events(kind):
        return rows("SELECT count(*) FROM audit_events WHERE kind = ?", kind)[0][0]

    def code():
        """OmniLink takes each code once, every 30 seconds. Rather than wait, forget the last one."""
        with sqlite3.connect(database, timeout=10) as db:
            db.execute("UPDATE admin_logins SET last_totp_step = 0")
        return totp(secret, totp_step())

    def sign_in(path, principal, paste=False, deny=False, tamper=False):
        """The bridge's ``login`` in WSL, answered in the browser. Returns its exit code and output."""
        login = subprocess.Popen([sys.executable, g2.BRIDGE, "login", url, "--credentials", path, *(["--paste"] if paste else [])],
                                 env=run.env, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        run.children.append(login)
        said = ""
        while not (line := login.stdout.readline()).startswith("http"):
            said += line
            if not line:
                return login.wait(), said, None
        _, consent, _ = browser.open(line.strip())
        _, _, page = browser.open(consent)
        form = {"request": hidden(page, "request"), "form_token": hidden(page, "form_token")}
        action = consent.split("?")[0]
        if deny:
            _, end, _ = browser.open(action, {**form, "action": "deny"})
        else:
            status, _, page = browser.open(action, {**form, "action": "approve", "admin": "root", "passphrase": PASSPHRASE,
                                                    "totp": code()})
            status, end, page = browser.open(action, {"request": hidden(page, "request"), "form_token": hidden(page, "form_token"),
                                                      "signed_in": hidden(page, "signed_in"), "action": "approve",
                                                      "principal": principal})
        seen = None
        if paste:
            pasted = end.replace("state=", "state=x") if tamper else end
        else:
            seen = browser.open(end)
        out, _ = login.communicate(pasted + "\n" if paste else None, timeout=30)
        return login.returncode, said + out, seen

    solo, pair = work / "solo.json", work / "pair.json"
    script = g2.BRIDGE
    if fault == "lock":
        script = work / "bridge-without-lock.py"
        script.write_text(g2.BRIDGE.read_text().replace("fcntl.LOCK_EX", "fcntl.LOCK_SH"))
    daemons = {}

    def mount(name, credentials):
        (work / name).mkdir()
        run.env[g3.SETTING] = "60"
        daemons[name] = run.spawn(f"{name}-mount", MCPFS, "mount", "stdio://", work / name, "--", sys.executable, script,
                                  "serve", "--credentials", credentials)
        check(f"1: the {name} mount is up", wait(lambda: os.path.ismount(work / name), 20),
              (work / f"{name}-mount.log").read_text()[-500:])

    good = {"solo": 0, "pair": 0}

    def call(name, label, tool="notes__echo"):
        done = run.call(name, tool, label=label)
        ok = done.returncode == 0 and json.loads(done.stdout) == {"result": label}
        good["solo" if name == "solo" else "pair"] += ok
        return ok, done.returncode, done.stdout + done.stderr

    def together(calls):
        with concurrent.futures.ThreadPoolExecutor() as pool:
            return list(pool.map(lambda c: call(*c), calls))

    def arrived(prefix=""):
        labels = [json.loads(line) for line in trace.read_text().splitlines()] if trace.exists() else []
        return [label for label in labels if label.startswith(prefix)]

    def edit(path, **fields):
        """Change what the credentials file says, under the lock the bridges use."""
        with open(f"{path}.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            data = {**json.loads(path.read_text()), **fields}
            bridge.write_private(path, data)
        return data

    # 1. Sign-in.
    status, said, seen = sign_in(solo, "pair" if fault == "principal" else "solo")
    check("1: sign-in from WSL, approved in the browser, succeeds", status == 0 and "Signed in" in said, (status, said))
    check("1: the browser's last page is the bridge's own", seen and seen[0] == 200 and "return to the terminal" in seen[2], seen)
    status, said, _ = sign_in(pair, "pair", paste=True)
    check("1: sign-in with --paste succeeds", status == 0 and "Signed in" in said, (status, said))
    check("1: credentials are the user's own, mode 600", all(p.stat().st_mode & 0o777 == 0o600 and p.stat().st_uid == os.getuid()
                                                          for p in (solo, pair)))
    none = work / "none.json"
    status, said, _ = sign_in(none, "solo", deny=True)
    check("1: a sign-in denied in the browser fails and says so", status == 1 and "not approved" in said and not none.exists(),
          (status, said))
    status, said, _ = sign_in(none, "solo", paste=True, tamper=True)
    check("1: an answer for another sign-in is refused", status == 1 and "not for this sign-in" in said and not none.exists(),
          (status, said))
    for name, credentials in (("solo", solo), ("pair-1", pair), ("pair-2", pair)):
        mount(name, credentials)
    tools = {name: run.search(name)[0] for name in daemons}
    want = {name: {f"notes__{tool}" for tool in GRANTS[name.split("-")[0]]} for name in daemons}
    check("1: the mount has the tools of the principal chosen, and no others", tools == want, tools)
    check("1: a call succeeds on every mount", all(ok for ok, *_ in together([(name, f"{name}-first") for name in daemons])))
    check("1: a tool granted to one principal only works on its mount", call("solo", "solo-own", "notes__solo_only")[0])
    refused = call("pair-1", "pair-other", "notes__solo_only")
    check("1: and is refused on the other's", refused[1] == 1 and g2.REFUSED in refused[2] and "pair-other" not in arrived(), refused)
    part_done(1)

    # 2. Two bridges share one sign-in. Both find the token about to expire at the same moment.
    results, refreshes = [], []
    for number in range(ROUNDS):
        edit(pair, expires_at=0)
        before = events("oauth.token_refreshed")
        results += together([(name, f"pair-r{number}-{name}-{i}") for name in ("pair-1", "pair-2") for i in range(2)])
        refreshes.append(events("oauth.token_refreshed") - before)
    check("2: two bridges, one sign-in: every call succeeds", all(ok for ok, *_ in results), [r for r in results if not r[0]])
    check("2: two bridges, one sign-in: each round refreshes once", refreshes == [1] * ROUNDS, refreshes)
    check("2: no refresh token was presented twice", events("oauth.refresh_reused") == 0)
    grants = dict(rows("SELECT principal_id, state FROM oauth_grants"))
    check("2: both grants are still active", grants == {"solo": "active", "pair": "active"}, grants)
    part_done(2)

    # 3. A command is killed while its call has the token refreshed.
    before, codes = events("oauth.token_refreshed"), []
    for number in range(ROUNDS):
        edit(pair, expires_at=0)
        child = subprocess.Popen([work / "pair-1/tools/omnilink_call", "--name", "notes__echo", "--arguments",
                                  json.dumps({"label": f"killed-{number}"})], env=run.env, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
        time.sleep(0.01 + 0.015 * number)
        child.kill()
        codes.append(child.wait())
        time.sleep(0.3)
    check("3: control, the commands died, and some refreshes had begun", codes == [-signal.SIGKILL] * ROUNDS
          and events("oauth.token_refreshed") > before, (codes, events("oauth.token_refreshed") - before))
    results = together([("pair-1", "pair-after-kill-1"), ("pair-2", "pair-after-kill-2")])
    check("3: the sign-in survives commands killed during a refresh", all(ok for ok, *_ in results)
          and events("oauth.refresh_reused") == 0, results)

    # 4. An access token expires for real, on mounts that stay up. One bridge knows, from the
    # credentials file. The other two believe that theirs is still good, and are refused.
    mounted = [line for line in Path("/proc/self/mountinfo").read_text().splitlines() if f" {work}/" in line]
    if fault in (None, "expiry"):
        edit(solo, expires_at=0), edit(pair, expires_at=0)
        together([("solo", "solo-fresh"), ("pair-1", "pair-fresh")])
        old = {"solo": json.loads(solo.read_text()), "pair": edit(pair, expires_at=time.time() + 3600)}
        ends = [rows("SELECT expires_at FROM oauth_tokens WHERE token_sha256 = ?",
                     hashlib.sha256(data["access_token"].encode()).hexdigest())[0][0] for data in old.values()]
        time.sleep(min(max(0, max(ends) - time.time()) + 1, ACCESS_SECONDS + 5))

        def answer(token):
            return httpx.post(url, json={"jsonrpc": "2.0", "id": 1, "method": "ping"}, trust_env=False, timeout=10,
                              headers={"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}).status_code
        codes = {who: answer(data["access_token"]) for who, data in old.items()}
        check("4: control, the gateway refuses the old access token", codes == {"solo": 401, "pair": 401}, codes)
        before = events("oauth.token_refreshed")
        ok = call("solo", "solo-expired")
        check("4: after the token expires, a call on the same mount succeeds", ok[0], ok)
        results = together([(name, f"pair-expired-{name}-{i}") for name in ("pair-1", "pair-2") for i in range(3)])
        check("4: so do calls of two bridges that are refused with 401 together", all(ok for ok, *_ in results), results)
        check("4: each sign-in was refreshed once", events("oauth.token_refreshed") - before == 2, events("oauth.token_refreshed") - before)
        new = {"solo": json.loads(solo.read_text()), "pair": json.loads(pair.read_text())}
        check("4: both tokens of each are new", all(new[w][k] != old[w][k] for w in new for k in ("access_token", "refresh_token")))
        check("4: the mounts are the same ones", mounted == [line for line in Path("/proc/self/mountinfo").read_text().splitlines()
              if f" {work}/" in line] and all(d.poll() is None for d in daemons.values()))
    part_done(4)

    # 5. An administrator revokes the grant. The access token has not expired.
    edit(pair, expires_at=0)
    check("5: control, a call succeeds before", call("pair-1", "pair-before-revocation")[0])

    def revoke(principal):
        grant, = rows("SELECT id FROM oauth_grants WHERE principal_id = ? AND state = 'active'", principal)
        return httpx.post(f"http://127.0.0.1:{admin_port}/api/v1/oauth/grants/{grant[0]}/revoke", json={}, trust_env=False,
                          headers={"Authorization": f"Bearer {root}"}, timeout=10)
    if fault != "revoke":
        answer = revoke("pair")
        check("5: the administrator revokes the grant", answer.status_code == 200, answer.text)
    left = json.loads(pair.read_text())["expires_at"] - time.time()
    check("5: control, the access token still had time left", left > 20, left)
    results = together([("pair-1", "pair-revoked-1"), ("pair-2", "pair-revoked-2")])
    check("5: after the grant is revoked, a call fails and says to sign in again",
          all(code == 1 and AGAIN in out and "not carried out" in out for _, code, out in results), results)
    check("5: and never reaches the upstream", not arrived("pair-revoked"), arrived("pair-revoked"))
    check("5: the other sign-in is not affected", call("solo", "solo-unaffected")[0])
    status, said, _ = sign_in(pair, "pair")
    results = together([("pair-1", "pair-again-1"), ("pair-2", "pair-again-2")])
    check("5: after signing in again, calls succeed on the same mounts", status == 0 and all(ok for ok, *_ in results), (said, results))

    # The checks for reuse above mean something only if OmniLink does punish it.
    stale = json.loads(solo.read_text())
    edit(solo, expires_at=0)
    call("solo", "solo-rotates")
    answer = httpx.post(stale["token_endpoint"], data={"grant_type": "refresh_token", "client_id": stale["client_id"],
                        "refresh_token": stale["refresh_token"], "resource": url}, trust_env=False, timeout=10)
    result = call("solo", "solo-after-reuse")
    check("5: control, a refresh token used twice ends the grant", answer.status_code in (400, 401)
          and events("oauth.refresh_reused") == 1 and result[1] == 1 and AGAIN in result[2], (answer.status_code, result))
    part_done(5)

    # 6. Accounts, and secrets.
    labels = [label for label in arrived() if not label.startswith("killed")]
    check("6: every call that succeeded reached the upstream once, and no other did",
          len(labels) == len(set(labels)) == sum(good.values()), (len(labels), good))
    counts = dict(rows("SELECT principal_id, count(*) FROM audit_events WHERE kind = 'invoke.result' AND "
                       "json_extract(detail, '$.status') = 'completed' GROUP BY 1"))
    # A killed command's call may have reached the upstream and finished: then it is recorded too,
    # and is the only kind of record that may be here besides the calls that succeeded.
    killed = sum(label.startswith("killed") for label in arrived())
    extra = counts.get("pair", 0) - good["pair"]
    print(f"     {killed} calls of killed commands reached the upstream, {extra} of them recorded as completed")
    check("6: OmniLink records each under the principal that signed in", counts == {**good, "pair": good["pair"] + extra}
          and 0 <= extra <= killed, (counts, good, killed))
    if fault == "leak":
        (work / "leak.log").write_text(json.loads(pair.read_text())["access_token"])
    private = {solo, pair}
    leaks = [str(path) for path in work.rglob("*") if path.is_file() and path not in private and "tools" not in path.parts
             and TOKEN.search(path.read_bytes())]
    for pid in g2.processes(work):
        for name in ("cmdline", "environ"):
            if TOKEN.search(Path(f"/proc/{pid}/{name}").read_bytes()):
                leaks.append(f"{pid} {name}")
    check("6: control, the token pattern finds the tokens in their own files", all(TOKEN.search(p.read_bytes()) for p in private))
    check("6: no token in any argument, environment, log or database", not leaks, leaks)
    part_done(6)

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
    fault = os.environ.pop("G4_FAULT", None) or None
    for name, path in (("G4 harness", HERE), ("G3 helpers", g3.HERE), ("G2 helpers", g2.HERE), ("bridge", g2.BRIDGE),
                       ("patched mcpfs-fusefs", MCPFS)):
        print(f"{name}, sha256 {hashlib.sha256(path.read_bytes()).hexdigest()}")
    print(f"{time.strftime('%FT%TZ', time.gmtime())}, uid {os.getuid()}, {os.uname().release}, Python {sys.version.split()[0]}")
    work, finished = Path(tempfile.mkdtemp(prefix="mcpfs-g4.")), False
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
    print("G4 FAIL" if g2.failed or not finished else "G4 PASS")
    return 1 if g2.failed or not finished else 0


def self_test():
    """The fault must be noticed by its own check, which must pass in an unbroken run. A
    broken run stops after the part that must notice, and only one waits for a token to
    expire. One by one: a second gate upsets the timing."""
    done = {name: subprocess.run([sys.executable, str(HERE)], env={**os.environ, "G4_FAULT": name}, text=True, timeout=300,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT) for name in ["", *FAULTS]}
    bad = 0
    for name, message in FAULTS.items():
        noticed = done[name].returncode == 1 and f"FAIL {message}: " in done[name].stdout and "G4 FAIL" in done[name].stdout
        clean = f"FAIL {message}" not in done[""].stdout
        bad += not (noticed and clean)
        print(f"{'PASS' if noticed and clean else 'FAIL'} {name}: exit {done[name].returncode}, FAIL {message}"
              + ("" if noticed else " (not noticed)") + ("" if clean else " (fails in the unbroken run too)"))
    print("SELF-TEST FAIL" if bad else "SELF-TEST PASS")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(self_test() if sys.argv[1:] == ["--self-test"] else main())
