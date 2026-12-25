"""Start one sandboxed stdio upstream (5c-3a): run as ``python -I -S`` with this file.

``argv``: the seccomp program as hex, then the bubblewrap command line, in which the
argument ``@SECCOMP_FD@`` stands for the descriptor this launcher creates. It sets the
resource limits, writes the program into a pipe that bubblewrap inherits, and replaces
itself with bubblewrap. It never imports OmniLink and never sees a secret: the
environment is passed through unchanged, never on a command line.
"""
import os
import resource
import sys

LIMITS = {resource.RLIMIT_CORE: 0, resource.RLIMIT_NOFILE: 1024}


def main() -> None:
    program, command = bytes.fromhex(sys.argv[1]), sys.argv[2:]
    for limit, value in LIMITS.items():
        _, hard = resource.getrlimit(limit)
        value = value if hard == resource.RLIM_INFINITY else min(value, hard)
        resource.setrlimit(limit, (value, value))
    read, write = os.pipe()
    os.write(write, program)
    os.close(write)
    os.set_inheritable(read, True)
    command = [str(read) if part == "@SECCOMP_FD@" else part for part in command]
    os.execv(command[0], command)


if __name__ == "__main__":
    main()
