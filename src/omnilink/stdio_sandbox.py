"""The sandbox every stdio upstream runs in, unless the operator opts out (5c-3a).

A stdio upstream is an operator-approved executable, but what it does once started
is its own. Since 5c-3a it runs inside **bubblewrap** by default:

- new user, PID, IPC, UTS and cgroup namespaces, and a network namespace with no
  interface but its own loopback, unless ``network: true``; no capabilities; no
  nested user namespaces; uid and gid ``65534`` inside; a new session;
- a read-only system (``/usr``, ``/lib``, ``/lib64``, ``/bin``, ``/sbin`` and the few
  ``/etc`` files name resolution and TLS need), a private ``/tmp``, ``/proc`` and a
  minimal ``/dev``. No home directory, database, configuration or OmniLink code is
  in view;
- the command itself and its working directory, read-only, plus what the operator
  lists: ``read`` (read-only) and ``write`` (read-write) paths;
- the same seccomp deny-list as plugins, except that processes may be started (an
  upstream may run helpers, inside its sandbox), with core dumps off and at most 1024
  open files;
- **descendants cannot outlive it.** The sandbox's processes live in their own PID
  namespace, whose first process dies with the session (``--die-with-parent``), and
  every process in the namespace dies with it, whatever process group or session it
  moved to.

The environment is the one Phase 2b already reduced (the SDK's fixed variables, the
configured ``env`` and ``pass_env``), passed through unchanged and never on a
command line.

**Fail closed.** Without bubblewrap (or off Linux x86_64) a sandboxed upstream is not
started: discovery and calls fail before anything runs. ``sandbox: false`` is the
operator's explicit opt-out, recorded in the audit log when the upstream is
registered or changed.
"""
from __future__ import annotations

import os
import platform
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

from .upstream import UpstreamError

MAX_PATHS = 32
SYSTEM = ("/usr", "/lib", "/lib64", "/bin", "/sbin")
ETC = ("/etc/ssl", "/etc/ca-certificates", "/etc/pki", "/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf",
       "/etc/localtime", "/etc/passwd", "/etc/group", "/etc/alternatives", "/etc/ld.so.cache", "/etc/ld.so.conf",
       "/etc/ld.so.conf.d", "/etc/gai.conf", "/etc/host.conf")
_RESERVED = ("/", "/proc", "/dev", "/sys", "/tmp")
LAUNCHER = str(Path(__file__).with_name("_sandbox_exec.py"))


class SandboxError(UpstreamError):
    pass


def _paths(value: object, name: str) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > MAX_PATHS:
        raise SandboxError(f"sandbox {name} must be a list of at most {MAX_PATHS} absolute paths")
    out = []
    for path in value:
        if not isinstance(path, str) or "\0" in path or not Path(path).is_absolute():
            raise SandboxError(f"sandbox {name} must be a list of at most {MAX_PATHS} absolute paths")
        normal = os.path.normpath(path)
        if normal in _RESERVED:
            raise SandboxError(f"sandbox {name} cannot name /, /proc, /dev, /sys or /tmp")
        out.append(normal)
    return tuple(sorted(set(out)))


@dataclass(frozen=True)
class StdioSandbox:
    network: bool = False
    read: tuple[str, ...] = ()
    write: tuple[str, ...] = ()

    @classmethod
    def parse(cls, value: object) -> "StdioSandbox | None":
        """``sandbox`` as configured: absent or an object (sandboxed), or ``false``
        (the operator's opt-out, returned as None)."""
        if value is False:
            return None
        if value is None or value is True:
            return cls()
        if not isinstance(value, dict):
            raise SandboxError("sandbox must be an object or false")
        unknown = set(value) - {"network", "read", "write"}
        if unknown:
            raise SandboxError("unknown sandbox fields; allowed: network, read, write")
        network = value.get("network", False)
        if not isinstance(network, bool):
            raise SandboxError("sandbox network must be true or false")
        return cls(network, _paths(value.get("read", []), "read"), _paths(value.get("write", []), "write"))

    def to_json(self) -> dict:
        out: dict = {}
        if self.network:
            out["network"] = True
        if self.read:
            out["read"] = list(self.read)
        if self.write:
            out["write"] = list(self.write)
        return out

    @classmethod
    def from_destination(cls, destination: dict) -> "StdioSandbox | None":
        stored = destination.get("sandbox", {})
        return None if stored is False else cls.parse(stored)


def _links(paths: list[str]) -> list[tuple[str, str]]:
    """Every symbolic link met while resolving ``paths``, as (link, target), in order."""
    out: list[tuple[str, str]] = []
    for path in paths:
        for _ in range(40):
            parts = Path(path).parts
            for i in range(2, len(parts) + 1):
                prefix = os.path.join(*parts[:i])
                if os.path.islink(prefix):
                    target = os.readlink(prefix)
                    if (prefix, target) not in out:
                        out.append((prefix, target))
                    rest = parts[i:]
                    path = os.path.normpath(os.path.join(os.path.dirname(prefix), target, *rest))
                    break
            else:
                break
    return out


def _inside(path: str, roots: tuple[str, ...]) -> bool:
    return any(path == root or path.startswith(root.rstrip("/") + "/") for root in roots)


def available() -> str:
    """bubblewrap's path; SandboxError if a sandbox cannot be built here."""
    if sys.platform != "linux" or platform.machine() not in ("x86_64", "AMD64"):
        raise SandboxError("stdio upstreams are sandboxed only on Linux x86_64; set sandbox: false to run "
                           "this one unsandboxed")
    bwrap = shutil.which("bwrap")
    if bwrap is None:
        raise SandboxError("stdio upstreams run in bubblewrap, which is not installed; install it, or set "
                           "sandbox: false to run this one unsandboxed")
    return bwrap


def command(sandbox: StdioSandbox, program: str, args: list[str], cwd: str) -> tuple[str, list[str]]:
    """The (command, args) that run ``program`` inside the sandbox, through the
    launcher. Raises SandboxError, before anything runs, if a sandbox cannot be built
    or a listed path is missing."""
    from .plugins import seccomp_program
    bwrap = available()
    for path in (*sandbox.read, *sandbox.write):
        if not os.path.exists(path):
            raise SandboxError("a sandbox path does not exist")
    binds: list[str] = []
    for path in SYSTEM + ETC:
        binds += ["--ro-bind-try", path, path]
    for path in sandbox.read:
        binds += ["--ro-bind", path, path]
    # The command (and what it links to) and the working directory, unless already in
    # view: a mount point cannot be created inside a read-only bind.
    shown = SYSTEM + sandbox.read + sandbox.write
    for path in sorted({program, os.path.realpath(program)} | ({cwd} if cwd not in ("/", "/tmp") else set())):
        if not _inside(path, shown):
            binds += ["--ro-bind", path, path]
    for path in sandbox.write:             # last: a write path inside a read-only one stays writable
        binds += ["--bind", path, path]
    # Symbolic links on the way to the command or a listed path (a versioned interpreter
    # reached through an alias directory, say) are recreated, unless already in view.
    for link, target in _links([program, *sandbox.read, *sandbox.write]):
        if not _inside(link, shown):
            binds += ["--symlink", target, link]
    line = [bwrap, "--unshare-all", *(["--share-net"] if sandbox.network else []), "--unshare-user",
            "--disable-userns", "--cap-drop", "ALL", "--uid", "65534", "--gid", "65534", "--hostname", "upstream",
            "--new-session", "--die-with-parent", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", *binds,
            "--chdir", cwd, "--seccomp", "@SECCOMP_FD@", "--", program, *args]
    python = os.path.realpath(sys.executable)
    return python, ["-I", "-S", LAUNCHER, seccomp_program(processes=True).hex(), *line]
