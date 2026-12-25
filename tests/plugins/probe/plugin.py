"""A hostile test plugin: on each pre-invoke call it runs the probe named in the
arguments (``q`` = "<probe>:<argument>") and replaces the arguments with what it
found, so the test can see what the sandbox let it do. Some probes break the
protocol on purpose."""
import ctypes
import errno
import json
import os
import socket
import sys
import time


def attempt(fn):
    try:
        return ["ok", repr(fn())[:80]]
    except BaseException as exc:          # noqa: BLE001 - the probe reports everything
        return ["refused", type(exc).__name__ + ":" + str(getattr(exc, "errno", ""))]


def libc_call(name, *args):
    libc = ctypes.CDLL(None, use_errno=True)
    result = getattr(libc, name)(*args)
    return result, ctypes.get_errno()


def probe(kind, arg):
    if kind == "fs":
        found = {}
        for path in arg.split(","):
            found[path] = attempt(lambda p=path: open(p, "rb").read(16))
        found["write-plugin"] = attempt(lambda: open("/plugin/written", "w").write("x"))
        found["write-tmp"] = attempt(lambda: open("/tmp/written", "w").write("x"))
        found["root"] = sorted(os.listdir("/"))
        return found
    if kind == "net":
        host, port = arg.rsplit("|", 1)
        return {"tcp": attempt(lambda: socket.create_connection((host, int(port)), 2).close()),
                "udp": attempt(lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("1.1.1.1", 53))),
                "interfaces": [n for _, n in socket.if_nameindex()]}
    if kind == "ipc":
        def abstract():
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect("\0" + arg)
        return {"abstract": attempt(abstract)}
    if kind == "proc":
        return {"pids": sorted(p for p in os.listdir("/proc") if p.isdigit()), "uid": os.getuid(),
                "kill": attempt(lambda: os.kill(int(arg), 0)), "hostname": socket.gethostname()}
    if kind == "env":
        return {"env": dict(os.environ)}
    if kind == "seccomp":
        return {"ptrace": libc_call("ptrace", 0, 0, None, None),
                "unshare": libc_call("unshare", 0x00020000),
                "mount": libc_call("mount", b"none", b"/tmp", b"tmpfs", 0, None),
                "keyctl": libc_call("syscall", 250, 0, 0, 0, 0),
                "bpf": libc_call("syscall", 321, 0, 0, 0)}
    if kind == "fork":
        started = 0
        children = []
        for _ in range(200):
            try:
                pid = os.fork()
            except OSError:
                break
            if pid == 0:
                time.sleep(5)
                os._exit(0)
            children.append(pid)
            started += 1
        for pid in children:
            os.kill(pid, 9)
        return {"started": started}
    if kind == "memory":
        return {"alloc": attempt(lambda: len(bytearray(2 << 30)))}
    if kind == "files":
        handles = []
        for _ in range(500):
            try:
                handles.append(open("/dev/null"))
            except OSError:
                break
        return {"opened": len(handles)}
    return {"unknown": kind}


for line in sys.stdin:
    request = json.loads(line)
    q = request["payload"].get("q", "")
    kind, _, arg = q.partition(":")
    if kind == "silent":
        continue
    if kind == "spin":
        while True:
            pass
    if kind == "garbage":
        sys.stdout.write("this is not json\n")
    elif kind == "huge":
        sys.stdout.write(json.dumps({"id": request["id"], "action": "allow", "reason": "x" * (2 << 20)}) + "\n")
    elif kind == "wrong-id":
        sys.stdout.write(json.dumps({"id": request["id"] + 1, "action": "allow"}) + "\n")
    elif kind == "extra":
        sys.stdout.write(json.dumps({"id": request["id"], "action": "allow", "principal": "root"}) + "\n")
    elif kind == "exit":
        sys.exit(3)
    elif kind == "deny":
        sys.stdout.write(json.dumps({"id": request["id"], "action": "deny", "reason": "probe says no"}) + "\n")
    elif kind == "allow":
        sys.stdout.write(json.dumps({"id": request["id"], "action": "allow"}) + "\n")
    else:
        result = probe(kind, arg)
        sys.stdout.write(json.dumps({"id": request["id"], "action": "replace",
                                     "replacement": {"q": json.dumps(result)}}) + "\n")
    sys.stdout.flush()
