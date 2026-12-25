"""Plugins with enforced containment (5a-2, architecture boundary 5).

A plugin is untrusted code that implements guardrail hooks. It never runs inside
OmniLink: each plugin is one long-lived worker process, started inside a sandbox,
that answers one hook call at a time over JSON lines on its stdin and stdout.
**What contains it is enforced outside it**, and nothing loads unless all of it is
available (otherwise OmniLink refuses to start):

- **bubblewrap** (``bwrap``): new user, PID, IPC, UTS, network and cgroup namespaces
  (no network at all: no interface but its own loopback); no capabilities; the user
  namespace cannot be nested; uid and gid ``65534`` inside; a new session; the
  environment cleared; and a filesystem of read-only system directories (``/usr``,
  ``/lib``, ``/lib64``, ``/bin``, the Python installation) with the plugin's own
  directory read-only at ``/plugin``, a private ``/tmp``, ``/proc`` and a minimal
  ``/dev``. No home directory, database, configuration, OmniLink code or secret is
  in view. The sandbox dies with OmniLink.
- **A seccomp filter** (built here as classic BPF, x86_64 only; other architectures
  refuse to load plugins): ``ptrace``, ``mount`` and the other mount APIs, ``unshare``,
  ``setns``, ``chroot``, ``pivot_root``, kernel modules, ``kexec``, ``bpf``,
  ``perf_event_open``, ``userfaultfd``, ``keyctl`` and keyrings, cross-process memory
  access, handle-based opens, ``io_uring``, ``personality`` and host administration
  calls fail with ``EPERM``; the x32 ABI is killed.
- **Resource limits** (``prlimit``, applied outside the sandbox before it starts):
  address space, CPU seconds, open files, file size and no core dumps. New processes
  are refused by the seccomp filter, not by a process limit.
- **Brokered IPC**: one JSON object per line each way, at most ``MAX_LINE`` bytes,
  answered within the hook's deadline. A plugin receives only the hook stage, the
  capability ID, the payload kind and the payload of its stage, never a principal,
  credential, destination or anything from the store. A late, malformed,
  oversized or mismatched answer fails the hook (a mandatory hook then denies), and
  the worker is killed and started again for the next call.

**Approval.** The operator's plugins file (``--plugins``) names each plugin's
directory, the permissions approved for it (a subset of what its manifest requests;
``egress`` and ``storage`` are never approved in 5a-2) and the hooks it implements:
stage, targets and ``mandatory`` (the default), as for guardrail policies. A hook
needs its stage's permission. Registering a plugin is never sufficient by itself:
the containment above is checked first.

**Not claimed.** Outside the namespaces the worker runs as the same OS user as
OmniLink (a dedicated system user is a deployment option, 5c); limits are
per-process (no cgroup budgets); seccomp is a deny-list.
"""
from __future__ import annotations

import asyncio
import json
import os
import platform
import shutil
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .core.guardrails import applies, _strings, _SUBJECT, _TARGET_ID, MAX_TARGETS
from .core.hooks import PERMISSIONS, HookContext, HookVerdict, PluginManifest, Stage

MAX_LINE = 1 << 20
MAX_MANIFEST = 64 << 10
MAX_PLUGINS = 16
MAX_FAILURES = 5                      # consecutive failures before the worker is not restarted
NEVER_APPROVED = frozenset({"egress", "storage"})
# No RLIMIT_NPROC: it counts every thread of the real user, OmniLink's own included, so
# for any non-root user it refused to start the sandbox at all (found by CI, 6a.1). New
# processes are refused by the seccomp filter instead, for every user, root included.
LIMITS = {"as": 512 << 20, "cpu": 300, "nofile": 64, "fsize": 1 << 20, "core": 0}

# -- seccomp ----------------------------------------------------------------------------------------------

AUDIT_ARCH_X86_64 = 0xC000003E
SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_ERRNO_EPERM = 0x00050000 | 1
X32_SYSCALL_BIT = 0x40000000
# x86_64 numbers of the system calls a plugin never needs.
BLOCKED_X86_64 = {
    "ptrace": 101, "syslog": 103, "personality": 135, "pivot_root": 155, "chroot": 161, "acct": 163,
    "mount": 165, "umount2": 166, "swapon": 167, "swapoff": 168, "reboot": 169, "iopl": 172, "ioperm": 173,
    "init_module": 175, "delete_module": 176, "quotactl": 179, "kexec_load": 246, "add_key": 248,
    "request_key": 249, "keyctl": 250, "unshare": 272, "perf_event_open": 298, "name_to_handle_at": 303,
    "open_by_handle_at": 304, "setns": 308, "process_vm_readv": 310, "process_vm_writev": 311,
    "finit_module": 313, "kexec_file_load": 320, "bpf": 321, "userfaultfd": 323, "io_uring_setup": 425,
    "io_uring_enter": 426, "io_uring_register": 427, "open_tree": 428, "move_mount": 429, "fsopen": 430,
    "fsconfig": 431, "fsmount": 432, "fspick": 433, "mount_setattr": 442,
}


def _insn(code: int, jt: int, jf: int, k: int) -> bytes:
    return struct.pack("HBBI", code, jt, jf, k)


SYS_CLONE, SYS_FORK, SYS_VFORK, SYS_CLONE3 = 56, 57, 58, 435
CLONE_THREAD = 0x00010000
SECCOMP_RET_ERRNO_ENOSYS = 0x00050000 | 38


def seccomp_program(processes: bool = False) -> bytes:
    """The classic-BPF seccomp filter (x86_64): kill other architectures and the x32
    ABI; EPERM the blocked calls; allow the rest. Unless ``processes`` (stdio
    upstreams, 5c-3a, which may run helpers inside their own sandbox), no new
    processes: ``fork``, ``vfork`` and ``clone`` without ``CLONE_THREAD`` fail, and
    ``clone3`` reports ENOSYS so the C library falls back to ``clone``, which holds
    whatever the OS user (a process limit is not enforced for root)."""
    LD_ABS, JEQ, JGE, JSET, RET = 0x20, 0x15, 0x35, 0x45, 0x06
    blocked = sorted(set(BLOCKED_X86_64.values()) | (set() if processes else {SYS_FORK, SYS_VFORK}))
    program = [_insn(LD_ABS, 0, 0, 4),                                  # arch
               _insn(JEQ, 1, 0, AUDIT_ARCH_X86_64),
               _insn(RET, 0, 0, SECCOMP_RET_KILL_PROCESS),
               _insn(LD_ABS, 0, 0, 0),                                  # syscall number
               _insn(JGE, 0, 1, X32_SYSCALL_BIT),
               _insn(RET, 0, 0, SECCOMP_RET_KILL_PROCESS)]
    if not processes:
        # clone: threads only (the low word of the first argument, the flags).
        program += [_insn(JEQ, 0, 4, SYS_CLONE),
                    _insn(LD_ABS, 0, 0, 16),
                    _insn(JSET, 0, 1, CLONE_THREAD),
                    _insn(RET, 0, 0, SECCOMP_RET_ALLOW),
                    _insn(RET, 0, 0, SECCOMP_RET_ERRNO_EPERM),
                    _insn(JEQ, 0, 1, SYS_CLONE3),
                    _insn(RET, 0, 0, SECCOMP_RET_ERRNO_ENOSYS)]
    for number in blocked:
        program += [_insn(JEQ, 0, 1, number), _insn(RET, 0, 0, SECCOMP_RET_ERRNO_EPERM)]
    program.append(_insn(RET, 0, 0, SECCOMP_RET_ALLOW))
    return b"".join(program)


# -- the containment check -------------------------------------------------------------------------------

class ContainmentUnavailable(RuntimeError):
    pass


@dataclass(frozen=True)
class Containment:
    bwrap: str
    prlimit: str
    python: str
    python_prefix: str


def containment() -> Containment:
    """The tools the sandbox needs, or ContainmentUnavailable (plugins never load
    without every part of it)."""
    if sys.platform != "linux" or platform.machine() not in ("x86_64", "AMD64"):
        raise ContainmentUnavailable("plugins are contained only on Linux x86_64")
    bwrap, prlimit = shutil.which("bwrap"), shutil.which("prlimit")
    if bwrap is None:
        raise ContainmentUnavailable("bubblewrap (bwrap) is not installed")
    if prlimit is None:
        raise ContainmentUnavailable("prlimit (util-linux) is not installed")
    python = os.path.realpath(sys.executable)
    return Containment(bwrap, prlimit, python, os.path.realpath(sys.base_prefix))


def sandbox_command(c: Containment, directory: Path, entry: str, seccomp_fd: int, memory: int) -> list[str]:
    binds = []
    for path in sorted({"/usr", "/lib", "/lib64", "/bin", c.python_prefix, os.path.dirname(c.python)}):
        binds += ["--ro-bind-try", path, path]
    limits = {**LIMITS, "as": memory}
    return [c.prlimit, *(f"--{k}={v}" for k, v in limits.items()), "--",
            c.bwrap, "--unshare-all", "--unshare-user", "--disable-userns", "--cap-drop", "ALL",
            "--uid", "65534", "--gid", "65534", "--hostname", "plugin", "--new-session", "--die-with-parent",
            "--clearenv", "--setenv", "PATH", "/usr/bin:/bin", *binds,
            "--ro-bind", str(directory), "/plugin", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
            "--chdir", "/tmp", "--seccomp", str(seccomp_fd), "--",
            c.python, "-I", "-S", "-B", "/plugin/" + entry]


# -- definitions --------------------------------------------------------------------------------------------

class PluginError(ValueError):
    pass


@dataclass(frozen=True)
class HookSpec:
    stage: Stage
    capabilities: tuple[str, ...]
    principals: tuple[str, ...]
    groups: tuple[str, ...]
    mandatory: bool


@dataclass(frozen=True)
class PluginDefinition:
    manifest: PluginManifest
    directory: Path
    entry: str
    approved: frozenset[str]
    hooks: tuple[HookSpec, ...]
    timeout: float
    memory: int


def _manifest(directory: Path) -> tuple[PluginManifest, str]:
    path = directory / "manifest.json"
    try:
        with open(path, "rb") as handle:
            body = handle.read(MAX_MANIFEST + 1)
        data = json.loads(body)
    except (OSError, ValueError) as exc:
        raise PluginError(f"{path} cannot be read as JSON") from exc
    if len(body) > MAX_MANIFEST or not isinstance(data, dict) or set(data) - {"name", "version", "requested_permissions",
                                                                             "entry"}:
        raise PluginError(f"{path} is not a plugin manifest")
    requested = data.get("requested_permissions", [])
    if not isinstance(requested, list) or not all(isinstance(p, str) for p in requested):
        raise PluginError(f"{path}: requested_permissions must be a list")
    version, entry = data.get("version"), data.get("entry", "plugin.py")
    if not isinstance(version, str) or not 0 < len(version) <= 32:
        raise PluginError(f"{path}: version must be short text")
    try:
        manifest = PluginManifest(data.get("name"), version, frozenset(requested))
    except ValueError as exc:
        raise PluginError(f"{path}: {exc}") from exc
    if not isinstance(entry, str) or "/" in entry or entry.startswith(".") or not entry.endswith(".py"):
        raise PluginError(f"{path}: entry must be a .py file in the plugin's directory")
    target = directory / entry
    if target.is_symlink() or not target.is_file():
        raise PluginError(f"{path}: the entry file must be a regular file in the plugin's directory")
    return manifest, entry


def parse_plugins(config: Any) -> list[PluginDefinition]:
    """The operator's plugins file: ``{"plugins": [...]}``, strictly validated."""
    entries = config.get("plugins") if isinstance(config, dict) else None
    if not isinstance(entries, list) or len(entries) > MAX_PLUGINS:
        raise PluginError(f"the plugins file must hold a list of at most {MAX_PLUGINS} plugins")
    out, names = [], set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) - {"name", "path", "approve", "hooks", "timeout_seconds",
                                                         "memory_mb"}:
            raise PluginError("a plugin entry has name, path, approve, hooks, timeout_seconds and memory_mb")
        path = entry.get("path")
        if not isinstance(path, str) or not Path(path).is_absolute():
            raise PluginError("a plugin's path must be an absolute directory")
        directory = Path(path).resolve()
        if not directory.is_dir():
            raise PluginError(f"{path} is not a directory")
        manifest, script = _manifest(directory)
        if entry.get("name") != manifest.name:
            raise PluginError(f"the plugin at {path} is named {manifest.name!r} in its manifest")
        if manifest.name in names:
            raise PluginError(f"plugin {manifest.name} is listed twice")
        names.add(manifest.name)
        approved = entry.get("approve", [])
        if not isinstance(approved, list) or not all(isinstance(p, str) for p in approved):
            raise PluginError(f"plugin {manifest.name}: approve must be a list of permissions")
        approved = frozenset(approved)
        if approved - PERMISSIONS:
            raise PluginError(f"plugin {manifest.name}: unknown permissions {sorted(approved - PERMISSIONS)}")
        if approved - manifest.requested_permissions:
            raise PluginError(f"plugin {manifest.name}: approved permissions it did not request")
        if approved & NEVER_APPROVED:
            raise PluginError(f"plugin {manifest.name}: egress and storage cannot be approved (5a-2)")
        hooks = entry.get("hooks")
        if not isinstance(hooks, list) or not hooks or len(hooks) > 8:
            raise PluginError(f"plugin {manifest.name}: hooks must list 1 to 8 hooks")
        specs = []
        for hook in hooks:
            if not isinstance(hook, dict) or set(hook) - {"stage", "capabilities", "principals", "groups", "mandatory"}:
                raise PluginError(f"plugin {manifest.name}: a hook has stage, capabilities, principals, groups "
                                  "and mandatory")
            try:
                stage = Stage(hook.get("stage"))
            except ValueError as exc:
                raise PluginError(f"plugin {manifest.name}: unknown stage") from exc
            if f"hook:{stage}" not in approved:
                raise PluginError(f"plugin {manifest.name}: hook:{stage} is not approved")
            capabilities = hook.get("capabilities")
            capabilities = ("*",) if capabilities == ["*"] else _strings(capabilities, "capabilities", _TARGET_ID,
                                                                         MAX_TARGETS, 300)
            if not capabilities:
                raise PluginError(f"plugin {manifest.name}: a hook needs capabilities")
            mandatory = hook.get("mandatory", True)
            if not isinstance(mandatory, bool):
                raise PluginError(f"plugin {manifest.name}: mandatory must be true or false")
            specs.append(HookSpec(stage, capabilities, _strings(hook.get("principals"), "principals", _SUBJECT,
                                                                MAX_TARGETS),
                                  _strings(hook.get("groups"), "groups", _SUBJECT, MAX_TARGETS), mandatory))
        timeout = entry.get("timeout_seconds", 2)
        memory = entry.get("memory_mb", 256)
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0.05 <= timeout <= 30:
            raise PluginError(f"plugin {manifest.name}: timeout_seconds must be from 0.05 to 30")
        if isinstance(memory, bool) or not isinstance(memory, int) or not 64 <= memory <= 4096:
            raise PluginError(f"plugin {manifest.name}: memory_mb must be from 64 to 4096")
        out.append(PluginDefinition(manifest, directory, script, approved, tuple(specs), float(timeout),
                                    memory << 20))
    return out


def load_plugins_file(path: str | os.PathLike) -> list[PluginDefinition]:
    try:
        with open(path, "rb") as handle:
            body = handle.read(MAX_MANIFEST + 1)
        config = json.loads(body)
    except (OSError, ValueError) as exc:
        raise PluginError("the plugins file cannot be read as JSON") from exc
    return parse_plugins(config)


# -- workers ------------------------------------------------------------------------------------------------

class PluginFailure(RuntimeError):
    pass


class Worker:
    """One plugin's sandboxed process: one request at a time; any failure kills it,
    and the next call starts a new one (until ``MAX_FAILURES`` in a row)."""

    def __init__(self, definition: PluginDefinition, contained: Containment):
        self.definition, self.contained = definition, contained
        self.process: asyncio.subprocess.Process | None = None
        self.failures = 0
        self.started = 0
        self._lock = asyncio.Lock()
        self._next = 0

    async def _start(self) -> asyncio.subprocess.Process:
        read, write = os.pipe()
        try:
            program = seccomp_program()
            os.write(write, program)
            os.close(write)
            write = -1
            command = sandbox_command(self.contained, self.definition.directory, self.definition.entry, read,
                                      self.definition.memory)
            process = await asyncio.create_subprocess_exec(
                *command, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL, pass_fds=(read,), limit=MAX_LINE + 2, env={"PATH": "/usr/bin:/bin"},
                start_new_session=True)
        finally:
            os.close(read)
            if write >= 0:
                os.close(write)
        self.started += 1
        return process

    async def kill(self) -> None:
        process, self.process = self.process, None
        if process is not None and process.returncode is None:
            try:
                os.killpg(process.pid, 9)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                await asyncio.wait_for(process.wait(), 5)
            except asyncio.TimeoutError:
                pass

    async def call(self, request: dict, timeout: float) -> dict:
        async with self._lock:
            if self.failures >= MAX_FAILURES:
                raise PluginFailure("the plugin failed too often and is not restarted")
            try:
                if self.process is None or self.process.returncode is not None:
                    self.process = await self._start()
                self._next += 1
                request = {**request, "id": self._next}
                line = json.dumps(request, separators=(",", ":"), ensure_ascii=True).encode() + b"\n"
                if len(line) > MAX_LINE:
                    raise PluginFailure("the request is too large for the plugin")
                self.process.stdin.write(line)
                await asyncio.wait_for(self.process.stdin.drain(), timeout)
                answer = await asyncio.wait_for(self.process.stdout.readline(), timeout)
                if not answer.endswith(b"\n") or len(answer) > MAX_LINE:
                    raise PluginFailure("the plugin's answer is missing or too large")
                data = json.loads(answer, parse_constant=_no_constant)
                if not isinstance(data, dict) or data.get("id") != self._next:
                    raise PluginFailure("the plugin answered something else")
                self.failures = 0
                return data
            except BaseException:
                self.failures += 1
                await self.kill()
                raise


def _no_constant(name):
    raise ValueError("not JSON")


class PluginHook:
    def __init__(self, engine, worker: Worker, spec: HookSpec):
        self.engine, self.worker, self.spec = engine, worker, spec
        name = worker.definition.manifest.name
        self.name = f"plugin:{name}:{spec.stage}"
        self.stage = spec.stage
        self.mandatory = spec.mandatory

    async def __call__(self, context: HookContext) -> HookVerdict:
        from .core.guardrails import Policy
        target = Policy(self.name, "argument", self.spec.capabilities, self.spec.principals, self.spec.groups,
                        self.mandatory, {})
        if not applies(target, context.principal_id, context.capability_id, self.engine.groups(context.principal_id)):
            return HookVerdict.allow()
        request = {"stage": str(context.stage), "capability_id": context.capability_id,
                   "payload_kind": context.payload_kind, "mode": context.mode,
                   "payload": json.loads(context.payload_json)}
        answer = await self.worker.call(request, self.worker.definition.timeout)
        action, reason = answer.get("action"), answer.get("reason", "")
        if not isinstance(reason, str) or len(reason) > 200:
            raise PluginFailure("the plugin's reason is not short text")
        if action == "allow" and set(answer) <= {"id", "action", "reason"}:
            return HookVerdict.allow()
        if action == "deny" and set(answer) <= {"id", "action", "reason"}:
            return HookVerdict.deny(reason or "denied by plugin")
        if action == "replace" and "replacement" in answer and set(answer) <= {"id", "action", "reason",
                                                                               "replacement"}:
            return HookVerdict.replace(answer["replacement"], reason)
        raise PluginFailure("the plugin's answer is not a verdict")


class PluginHost:
    """The approved plugins' workers and hooks for one runtime."""

    def __init__(self, definitions: list[PluginDefinition], engine):
        self.contained = containment() if definitions else None      # raises: nothing loads without it
        self.workers = [Worker(d, self.contained) for d in definitions]
        self.hooks = [PluginHook(engine, w, spec) for w in self.workers for spec in w.definition.hooks]

    async def stop(self) -> None:
        for worker in self.workers:
            await worker.kill()
