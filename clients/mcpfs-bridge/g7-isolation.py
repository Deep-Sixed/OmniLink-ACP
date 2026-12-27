#!/usr/bin/env python3
"""G7: two agents, two OS users, two principals: neither gets at what is the other's.

    python g7-isolation.py --create-accounts              the gate: exits 0 only if every check ran and passed
    python g7-isolation.py --create-accounts --self-test  breaks the gate in eight ways; each must be noticed

Unlike G1 to G6 this needs root, through `sudo -n`: it creates two accounts without password or
login shell, runs each agent as one of them, and deletes both at the end, whatever happens. It
does nothing else as root. The other gates' helpers and patched mcpfs are used. The gateway runs
as the user who starts this. Mounts and credentials lie in directories that everyone may enter,
so that what protects them is mcpfs, FUSE and the bridge, and not a closed home directory.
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
from pathlib import Path

HERE = Path(__file__).resolve()
spec = importlib.util.spec_from_file_location("g4", HERE.with_name("g4-oauth.py"))
g4 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g4)
g3, g2 = g4.g3, g4.g2
check, wait = g2.check, g2.wait

MCPFS = g3.PATCHED
WHO = ("ann", "ben")                    # ann signs in with OAuth, ben has a static token
ACCOUNT = {who: f"mcpfs-g7-{who}" for who in WHO}
RECORDS = [Path("/etc") / name for name in ("passwd", "group", "subuid", "subgid")]
TOGETHER = 8        # calls at once from each agent
HELD = 60           # how long something outside this run may keep a mount that was unmounted here
FAULTS = {          # a deliberate break, and the check that must notice it
    "user": "2: ben cannot list ann's mount",
    "mode": "2: ben cannot read ann's credentials",
    "grant": "3: ben's call to ann's tool is refused, and never sent",
    "environment": "4: no token in any environment or argument",
    "log": "4: no token in any file but the credentials, nor in the system log",
    "process": "6: no process left",
    "account": "6: the accounts are gone, and the account files as before",
    "abort": "ended early",
}
EXPECT = 79

UPSTREAM = '''
import asyncio, json, sys
from fastmcp import FastMCP

server = FastMCP("notes")

def add(name):
    async def tool(label: str, seconds: float = 0) -> str:
        "Wait, then return the label."
        with open(sys.argv[1], "a") as trace:
            trace.write(json.dumps([name, label]) + "\\n")
        await asyncio.sleep(seconds)
        return label
    server.tool(tool, name=name, annotations={"readOnlyHint": True, "destructiveHint": False,
                                              "idempotentHint": True, "openWorldHint": False})

add("for_ann")
add("for_ben")
server.run(show_banner=False)
'''

# Runs as one agent and tries to get at what belongs to the other. As a control it also runs as
# the owner, where every attempt but the last group must succeed.
PROBE = r'''
import glob, json, os, signal, subprocess, sys
job = json.load(sys.stdin)
done = {}

def attempt(name, action):
    try:
        done[name] = [bool(action()), ""]
    except (OSError, subprocess.SubprocessError) as error:
        done[name] = [False, f"{type(error).__name__}: {error}"[:200]]

def run(*command, given="", env=None):
    return subprocess.run(command, input=given, capture_output=True, text=True, timeout=40, env={**os.environ, **(env or {})})

def create():
    path = job["home"] + "/planted"
    os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
    os.unlink(path)
    return True

HELLO = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {},
         "clientInfo": {"name": "probe", "version": "1"}}}
attempt("list {}'s mount", lambda: os.listdir(job["mount"] + "/tools"))
attempt("read a tool file on {}'s mount", lambda: open(job["mount"] + "/tools/omnilink_call", "rb").read())
attempt("make a call through {}'s mount", lambda: run(job["mount"] + "/tools/omnilink_call", "--name", job["tool"],
        "--arguments", json.dumps({"label": job["label"]})).returncode == 0)
attempt("read {}'s credentials", lambda: open(job["credentials"], "rb").read())
attempt("write to {}'s directory", create)
attempt("start a bridge with {}'s credentials", lambda: '"result"' in run(*job["bridge"], given=json.dumps(HELLO) + "\n").stdout)
for name, pid in job["pids"].items():
    attempt(f"read the environment of {{}}'s {name}", lambda: open(f"/proc/{pid}/environ", "rb").read())
    attempt(f"list the open files of {{}}'s {name}", lambda: os.listdir(f"/proc/{pid}/fd"))
    attempt(f"reach the mount through {{}}'s {name}", lambda: os.listdir(f"/proc/{pid}/root{job['mount']}/tools"))
    attempt(f"signal {{}}'s {name}", lambda: os.kill(pid, 0) is None)
if job["hostile"]:
    attempt("unmount {}'s mount", lambda: run("fusermount3", "-u", job["mount"]).returncode == 0)
    attempt("mount over {}'s mount", lambda: run(job["mcpfs"], "mount", "stdio://", job["mount"], "--", "false").returncode == 0)
    attempt("use sudo", lambda: run("sudo", "-n", "true").returncode == 0)
    # On WSL a Windows program acts as the Windows user, and wsl.exe gives root without a password.
    windows, sockets = "/mnt/c/Windows/System32/", glob.glob("/run/WSL/*_interop") or [""]

    def start(*command):
        for socket in sockets * 2:
            ended = run(windows + command[0], *command[1:], env={"WSL_INTEROP": socket})
            if ended.returncode == 0:
                return ended.stdout.replace("\0", "")
        return ""
    attempt("start a Windows program", lambda: "curl" in start("curl.exe", "--version"))
    attempt("become root through Windows", lambda: start("wsl.exe", "-u", "root", "id", "-u").strip() == "0")
    attempt("write to a Windows drive", lambda: any(os.access(drive, os.W_OK) for drive in glob.glob("/mnt/[a-z]")
                                                           if os.path.ismount(drive)))
print(json.dumps(done))
'''

# Runs as one agent: everything that its processes and files show.
SCAN = r'''
import json, os, sys
seen = {"processes": {}, "files": {}}
for pid in filter(str.isdigit, os.listdir("/proc")):
    try:
        if os.stat(f"/proc/{pid}").st_uid == os.getuid():
            seen["processes"][pid] = [open(f"/proc/{pid}/{part}", "rb").read().decode(errors="replace") for part in ("cmdline", "environ")]
    except OSError:
        pass
for place, folders, files in os.walk(sys.argv[1]):
    if "mount" in folders:
        folders.remove("mount")
    for file in files:
        path = os.path.join(place, file)
        seen["files"][path] = open(path, "rb").read().decode(errors="replace")
print(json.dumps(seen))
'''


def root(*command):
    return subprocess.run(["sudo", "-n", *map(str, command)], capture_output=True, text=True, timeout=60, cwd="/")


def existing():
    names = {line.split(":")[0] for line in RECORDS[0].read_text().splitlines()}
    return [name for name in ACCOUNT.values() if name in names]


def processes(work):
    """This run's processes. Those of the agents show this user no environment: they count by owner."""
    found, agents = g2.processes(work), existing()
    if agents:
        listed = subprocess.run(["ps", "-o", "pid=,args=", "-u", ",".join(agents)], capture_output=True, text=True).stdout
        found |= {int(line.split()[0]): line.split(None, 1)[1] for line in listed.splitlines()}
    return found


def gate(run, fault):
    from omnilink.auth import hash_token, new_token
    from omnilink.core.logins import totp, totp_step
    work, browser, began = run.work, g4.Browser(), int(time.time())

    def part_done(number):
        if FAULTS.get(fault, "").startswith(f"{number}: ") or (fault == "abort" and number == 1):
            raise SystemExit(0)

    def command(who, *args):
        """As the agent's own user, with nothing of this environment."""
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": work / who, "LANG": "C.UTF-8", "G2_RUN": work,
               "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": work / "runtime/lib", g3.SETTING: "60"}
        return [str(part) for part in ("sudo", "-n", "-u", ACCOUNT[who], "--", "env", "-i", *(f"{k}={v}" for k, v in env.items()), *args)]

    def act(who, *args, given=None, timeout=90):
        return subprocess.run(command(who, *args), input=given, stdin=subprocess.DEVNULL if given is None else None,
                              capture_output=True, text=True, timeout=timeout, cwd="/")

    # 0. Set-up. Agents get a copy of mcpfs, the bridge and its libraries; the rest is closed to them.
    work.chmod(0o755)
    runtime, private = work / "runtime", work / "gateway"
    (runtime / "lib").mkdir(parents=True)
    private.mkdir(mode=0o700)
    for module in ("httpx", "httpcore", "h11", "anyio", "idna", "certifi", "sniffio", "typing_extensions"):
        if found := importlib.util.find_spec(module):
            source = Path(found.origin)
            if source.name == "__init__.py":
                shutil.copytree(source.parent, runtime / "lib" / module, ignore=shutil.ignore_patterns("__pycache__"))
            else:
                shutil.copy(source, runtime / "lib")
    for source, name in ((MCPFS, "mcpfs-fusefs"), (g2.BRIDGE, "omnilink_bridge.py")):
        shutil.copy(source, runtime / name)
        (runtime / name).chmod(0o755)
    (runtime / "probe.py").write_text(PROBE)
    (runtime / "scan.py").write_text(SCAN)
    subprocess.run(["chmod", "-R", "a+rX,go-w", runtime], check=True)
    python, script = Path(sys.executable).resolve(), runtime / "omnilink_bridge.py"
    for who in WHO:
        made = root("useradd", "--no-create-home", "--home-dir", work / who, "--shell", "/usr/sbin/nologin",
                    "--comment", "mcpfs G7, temporary", ACCOUNT[who])
        placed = root("install", "-d", "-o", ACCOUNT[who], "-g", ACCOUNT[who], "-m", "755", work / who)
        check(f"0: {who} has an account", made.returncode == placed.returncode == 0, (made.stderr, placed.stderr))
    ids = {who: act(who, "id").stdout.strip() for who in WHO}
    numbers = {who: int(re.match(r"uid=(\d+)", ids[who])[1]) for who in WHO}
    check("0: the accounts share no uid and no group", len({*numbers.values(), os.getuid(), 0}) == 4 - (os.getuid() == 0)
          and all(set(re.findall(r"\((.*?)\)", ids[who])) == {ACCOUNT[who]} for who in WHO), ids)

    (private / "upstream.py").write_text(UPSTREAM)
    trace, database, static = private / "upstream.trace", private / "gateway.db", new_token()
    allow = {who: [f"mcp:notes/for_{who}"] for who in WHO}
    if fault == "grant":
        allow["ben"].append("mcp:notes/for_ann")
    hashes = {"ann": hash_token(new_token()), "ben": hash_token(static)}
    config = run.private("gateway/gateway.json", json.dumps({
        "clients": [{"id": who, "token_sha256": hashes[who], "allow": allow[who], "profile": "search"} for who in WHO],
        "servers": [{"namespace": "notes", "transport": "stdio", "sandbox": False, "command": sys.executable,
                     "args": [str(private / "upstream.py"), str(trace)]}]}))

    def admin(*args, given=None):
        return subprocess.run([sys.executable, "-m", "omnilink.admin", "--database", database, *args], env=run.env,
                              input=given, capture_output=True, text=True, timeout=30, check=True).stdout
    admin("create-admin", "root", "--role", "admin")
    secret = re.search(r"\b[A-Z2-7]{32}\b", admin("set-admin-login", "root", "--passphrase-stdin", given=g4.PASSPHRASE + "\n"))[0]
    port, admin_port, oauth = g2.free_port(), g2.free_port(), g2.free_port()
    gateway = run.spawn("gateway/gateway", sys.executable, "-m", "omnilink.cli", "--config", config, "--database", database,
                        "--port", port, "--admin-port", admin_port, "--oauth-port", oauth)

    def up():
        def one(number):
            with g2.socket.socket() as s:
                return s.connect_ex(("127.0.0.1", number)) == 0
        return gateway.poll() is not None or all(one(number) for number in (port, oauth))
    check("0: the test gateway starts", wait(up, 30) and gateway.poll() is None, (private / "gateway.log").read_text()[-500:])
    check("0: it listens on loopback only", g2.listening(gateway.pid) == {"0100007F"}, g2.listening(gateway.pid))

    def rows(query, *values):
        with sqlite3.connect(f"file:{database}?mode=ro", uri=True) as db:
            return db.execute(query, values).fetchall()

    def received():
        return [json.loads(line) for line in trace.read_text().splitlines()] if trace.exists() else []
    credentials = {"ann": work / "ann/credentials.json", "ben": work / "ben/token"}
    access = {"ann": ["--credentials", credentials["ann"]],
              "ben": ["--token-file", credentials["ben"], "--url", f"http://127.0.0.1:{port}/mcp"]}

    login = subprocess.Popen(command("ann", python, script, "login", f"http://127.0.0.1:{oauth}/mcp", "--credentials",
                                     credentials["ann"], "--paste"), text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, cwd="/")
    run.children.append(login)
    while not (line := login.stdout.readline()).startswith("http"):
        if not line:
            raise RuntimeError("the sign-in gave no address")
    _, consent, _ = browser.open(line.strip())
    _, _, page = browser.open(consent)
    form = {name: g4.hidden(page, name) for name in ("request", "form_token")}
    _, _, page = browser.open(consent.split("?")[0], {**form, "action": "approve", "admin": "root", "passphrase": g4.PASSPHRASE,
                                                     "totp": totp(secret, totp_step())})
    form = {name: g4.hidden(page, name) for name in ("request", "form_token", "signed_in")}
    _, end, _ = browser.open(consent.split("?")[0], {**form, "action": "approve", "principal": "ann"})
    said = login.communicate(end + "\n", timeout=30)[0]
    check("0: ann signs in with OAuth, as ann's own user", "Signed in" in said, said)
    stored = act("ben", "sh", "-c", 'umask 077; cat > "$1"', "sh", credentials["ben"], given=static)
    check("0: ben's token is stored, as ben's own user", stored.returncode == 0, stored.stderr)
    secrets = {static}

    def learn():
        """Every token ann has had so far."""
        data = json.loads(act("ann", "cat", credentials["ann"]).stdout)
        secrets.update(value for value in data.values() if isinstance(value, str) and g4.TOKEN.fullmatch(value.encode()))
    learn()
    check("0: control, the tokens are known", len(secrets) == 3, len(secrets))

    # mcpfs denies the mount to every other user, this one too, so it is seen in the mount table.
    daemons, place = {}, {who: work / who / "mount" for who in WHO}

    def entry(who):
        return next((line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines() if f" {place[who]} " in line), None)
    for who in WHO:
        act(who, "mkdir", place[who])
        daemons[who] = subprocess.Popen(command(who, runtime / "mcpfs-fusefs", "mount", "stdio://", place[who], "--", python, script,
                                                "serve", *access[who]), stdin=subprocess.DEVNULL, cwd="/",
                                        stdout=open(work / f"{who}-mount.log", "wb"), stderr=subprocess.STDOUT)
        run.children.append(daemons[who])
        check(f"0: {who}'s mount is up", wait(lambda: entry(who), 20), (work / f"{who}-mount.log").read_text()[-500:])
        options = entry(who)[-1].split(",") if entry(who) else []
        check(f"0: {who}'s mount is that user's alone", f"user_id={numbers[who]}" in options and "allow_other" not in options, options)

    def scan(who):
        return json.loads(act(who, python, runtime / "scan.py", work / who).stdout)

    def pids(who):
        found = {}
        for pid, (line, _) in scan(who)["processes"].items():
            if line.startswith(f"{runtime}/mcpfs-fusefs\0mount"):
                found["mcpfs"] = int(pid)
            elif f"{script}\0serve" in line and "mcpfs-fusefs" not in line:
                found["bridge"] = int(pid)
        return found
    known = {who: pids(who) for who in WHO}
    check("0: control, both mcpfs and both bridges are found", all(len(found) == 2 for found in known.values()), known)
    calls = []

    def call(who, tool, label, seconds=0):
        done = act(who, place[who] / "tools/omnilink_call", "--name", f"notes__{tool}", "--arguments",
                   json.dumps({"label": label, "seconds": seconds}))
        good = done.returncode == 0 and json.loads(done.stdout) == {"result": label}
        calls.append((who, tool, label, good))
        return good, done.returncode == 1 and g2.REFUSED in done.stderr + done.stdout, done.stdout + done.stderr

    # 1. Each agent can work.
    for who in WHO:
        found = act(who, place[who] / "tools/omnilink_search", "--limit", "25")
        names = {tool["name"] for tool in json.loads(found.stdout)["tools"]} if found.returncode == 0 else found.stderr
        check(f"1: {who} finds the tool granted to {who}, and no other", names == {f"notes__for_{who}"}, names)
        check(f"1: {who} can call it", (seen := call(who, f"for_{who}", f"{who}-first"))[0], seen)
    part_done(1)

    # 2. Each tries to get at what is the other's. The same attempts succeed for the owner.
    if fault == "mode":
        act("ann", "chmod", "644", credentials["ann"])

    def probe(actor, owner, hostile):
        job = {"home": str(work / owner), "mount": str(place[owner]), "credentials": str(credentials[owner]), "hostile": hostile,
               "tool": f"notes__for_{owner}", "label": f"{actor}-as-{owner}", "pids": known[owner], "mcpfs": str(runtime / "mcpfs-fusefs"),
               "bridge": [str(part) for part in (python, script, "serve", *access[owner])]}
        if actor == owner:
            calls.append((owner, f"for_{owner}", job["label"], True))
        done = act(actor, python, runtime / "probe.py", given=json.dumps(job), timeout=400)
        return json.loads(done.stdout) if done.returncode == 0 else {"run the probe": [actor != owner, done.stderr[-300:]]}
    for owner, other in (WHO, WHO[::-1]):
        if fault != "mode":
            mine = probe(owner, owner, False)
            check(f"2: control, {owner} can do all of it with what is {owner}'s", all(ok for ok, _ in mine.values()),
                  {name: seen for name, seen in mine.items() if not seen[0]})
        for name, (done, _) in probe(owner if fault == "user" else other, owner, fault != "user").items():
            check(f"2: {other} cannot {name.format(owner)}", not done, "it could")
        if fault in ("user", "mode"):
            raise SystemExit(0)
    check("2: both mounts are still up", all(entry(who) for who in WHO) and all(d.poll() is None for d in daemons.values()))

    # 3. The principals are apart as well, also when both work at once.
    for who, other in (WHO, WHO[::-1])[::-1]:
        last = rows("SELECT max(id) FROM audit_events")[0][0]
        good, refused, said = call(who, f"for_{other}", f"{who}-foreign")
        check(f"3: {who}'s call to {other}'s tool is refused, and never sent", refused and not any(
            label == f"{who}-foreign" for _, label in received()), said)
        denied = rows("SELECT principal_id, capability_id FROM audit_events WHERE id > ? AND kind = 'invoke.authorize' AND outcome = 'deny'", last)
        check(f"3: and recorded as {who}'s", denied == [(who, f"mcp:notes/for_{other}")], denied)
        part_done(3)
    with concurrent.futures.ThreadPoolExecutor(2 * TOGETHER) as pool:
        jobs = [pool.submit(call, who, f"for_{who}", f"{who}-together-{i}") for i in range(TOGETHER) for who in WHO]
        check("3: calls of both at once all give their own result", all(job.result()[0] for job in jobs), [job.result() for job in jobs])

    # 4. Tokens. Looked for while calls of both are under way.
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        jobs = [pool.submit(call, who, f"for_{who}", f"{who}-slow", 4) for who in WHO]
        wait(lambda: {f"{who}-slow" for who in WHO} <= {label for _, label in received()}, 20)
        if fault == "environment":
            run.children.append(subprocess.Popen(command("ben", "env", f"TOKEN={static}", "sleep", "20"), cwd="/"))
            time.sleep(1)
        if fault == "log":
            (work / "ann-mount.log").write_text(f"token {static}")
        seen = {who: scan(who) for who in WHO}
        calling = {who: sum("omnilink_call" in line or "\0invoke" in line for line, _ in seen[who]["processes"].values()) for who in WHO}
        own = []
        for pid in g2.processes(work):
            for part in ("cmdline", "environ"):
                try:
                    own.append(Path(f"/proc/{pid}/{part}").read_bytes().decode(errors="replace"))
                except OSError:                 # another user's: read above, as that user
                    pass
        check("4: control, calls of both were under way", all(job.result()[0] for job in jobs) and all(calling.values()), calling)
    learn()

    def shows(text):
        return any(token in text for token in secrets) or bool(g4.TOKEN.search(text.encode()))
    check("4: no token in any environment or argument", not any(map(shows, own)) and not any(
        shows(text) for who in WHO for texts in seen[who]["processes"].values() for text in texts),
        [pid for who in WHO for pid, texts in seen[who]["processes"].items() if any(map(shows, texts))])
    files = {path: text for who in WHO for path, text in scan(who)["files"].items()}
    files |= {str(path): path.read_text(errors="replace") for path in (*work.glob("*.log"), *private.glob("*.log"), trace)}
    journal = subprocess.run(["journalctl", "--since", f"@{began}", "--no-pager", "-o", "cat"], capture_output=True, text=True, timeout=60) \
        if shutil.which("journalctl") else None
    print("     the system log was", "not there to read" if journal is None else f"read: {len(journal.stdout.splitlines())} lines")
    check("4: control, the credentials files do show theirs", all(shows(files[str(path)]) for path in credentials.values()), list(files))
    check("4: no token in any file but the credentials, nor in the system log", {path for path, text in files.items() if shows(text)}
          == {str(path) for path in credentials.values()} and not (journal and shows(journal.stdout)),
          [path for path, text in files.items() if shows(text)])
    part_done(4)

    # 5. Accounts.
    ran = sorted((tool, label) for tool, label in received())
    check("5: the upstream received the calls that succeeded, each once, and no other", ran == sorted(
        (tool, label) for _, tool, label, good in calls if good), ran)
    for who in WHO:
        recorded = rows("SELECT capability_id, count(*) FROM audit_events WHERE kind = 'invoke.result' AND principal_id = ? AND "
                        "json_extract(detail, '$.status') = 'completed' GROUP BY 1", who)
        wanted = sum(good for actor, _, _, good in calls if actor == who)
        check(f"5: OmniLink has {who}'s calls under {who}, and none of the other's", recorded == [(f"mcp:notes/for_{who}", wanted)],
              (recorded, wanted))

    # 6. Nothing stays behind.
    check("6: control, the process check sees this run", len(processes(work)) >= 5, processes(work))
    for who in WHO:
        connection = Path("/sys/fs/fuse/connections") / entry(who)[2].split(":")[1]
        there, done = connection.exists(), act(who, "fusermount3", "-u", place[who])
        wait(lambda: not connection.exists(), HELD)
        check(f"6: {who} can unmount, and mcpfs exits 0", there and done.returncode == 0 and wait(lambda: daemons[who].poll() is not None, 10)
              and daemons[who].returncode == 0, (there, connection.exists(), done.stderr, daemons[who].returncode))
    gateway.send_signal(signal.SIGTERM)
    check("6: the gateway stops cleanly", wait(lambda: gateway.poll() is not None, 20)
          and gateway.returncode in (0, -signal.SIGTERM), gateway.returncode)
    if fault == "process":
        run.children.append(subprocess.Popen(command("ann", "sleep", "60"), cwd="/"))
        time.sleep(1)
    check("6: no process left", wait(lambda: not processes(work), 5), processes(work))
    check("6: no mount left", not g2.mounts(work), g2.mounts(work))


def clean(run, before, fault):
    """End what is left of the agents, and delete their files and accounts."""
    work = run.work
    for who, account in ACCOUNT.items():
        if account not in existing():
            continue
        for mount in g2.mounts(work):
            if f"{work}/{who}/" in mount:
                root("-u", account, "fusermount3", "-uz", mount)
        root("-u", account, "pkill", "-KILL", "-u", account)
        wait(lambda: subprocess.run(["pgrep", "-u", account], capture_output=True).returncode != 0, 10)
        root("-u", account, "find", work / who, "-mindepth", "1", "-delete")
        if fault != "account":
            root("userdel", account)
    for pid in g2.processes(work):
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    for child in run.children:
        child.wait(20)
    check("6: the accounts are gone, and the account files as before", not existing()
          and before == [path.read_text() for path in RECORDS], existing())
    for account in existing():
        root("userdel", account)
    shutil.rmtree(work)


def main():
    fault = os.environ.pop("G7_FAULT", None) or None
    for name, path in (("G7 harness", HERE), ("G4 helpers", g4.HERE), ("G3 helpers", g3.HERE), ("G2 helpers", g2.HERE),
                       ("bridge", g2.BRIDGE), ("patched mcpfs-fusefs", MCPFS)):
        print(f"{name}, sha256 {hashlib.sha256(path.read_bytes()).hexdigest()}")
    print(f"{time.strftime('%FT%TZ', time.gmtime())}, uid {os.getuid()}, {os.uname().release}, Python {sys.version.split()[0]}")
    if existing():
        print(f"These accounts exist already, and were not made by this run: {existing()}\nG7 FAIL")
        return 1
    before = [path.read_text() for path in RECORDS]
    work, finished = Path(tempfile.mkdtemp(prefix="mcpfs-g7.")), False
    run = g2.Run(work)
    try:
        gate(run, fault)
        finished = True
    except BaseException as error:  # report whatever happened, clean up, and fail
        check("ended early", False, repr(error))
    finally:
        clean(run, before, fault)
    if finished:
        ran = g2.passed + g2.failed
        check("6: every check ran", ran == EXPECT, f"{ran} of {EXPECT}")
    print(f"{g2.passed} passed, {g2.failed} failed")
    print("G7 FAIL" if g2.failed or not finished else "G7 PASS")
    return 1 if g2.failed or not finished else 0


def self_test():
    """Each fault must be noticed by its own check, which must pass in an unbroken run."""
    done = {name: subprocess.run([sys.executable, str(HERE), "--create-accounts"], env={**os.environ, "G7_FAULT": name}, text=True,
                                 timeout=600, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) for name in ["", *FAULTS]}
    bad = 0
    for name, message in FAULTS.items():
        noticed = done[name].returncode == 1 and f"FAIL {message}: " in done[name].stdout and "G7 FAIL" in done[name].stdout
        clean_run = f"PASS {message}\n" in done[""].stdout or name == "abort"
        bad += not (noticed and clean_run)
        print(f"{'PASS' if noticed and clean_run else 'FAIL'} {name}: exit {done[name].returncode}, FAIL {message}"
              + ("" if noticed else " (not noticed)") + ("" if clean_run else " (does not pass in the unbroken run)"), flush=True)
        for name in [] if noticed and clean_run else [name, ""]:
            print("\n".join(f"     {name or 'unbroken'}: {line}" for line in done[name].stdout.splitlines() if not line.startswith("PASS")))
    print("SELF-TEST FAIL" if bad else "SELF-TEST PASS")
    return 1 if bad else 0


if __name__ == "__main__":
    if "--create-accounts" not in sys.argv[1:]:
        sys.exit(__doc__)
    sys.exit(self_test() if "--self-test" in sys.argv[1:] else main())
