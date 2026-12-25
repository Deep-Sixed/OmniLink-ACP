"""OmniLink Vault, phase 5c.2: ``omnilink vault`` and the ``jarvis-secret`` wrapper
(docs/openbao-phase-5c-plan.md, docs/openbao-secrets-design.md "Commands").

A principal's command line for the secrets API (5c.1). It keeps ``jarvis-secret``'s
five commands, their output and their exit codes, and adds ``run``, ``list``,
``meta``, ``set``, ``delete``, ``login`` and ``logout``:

- exit ``0`` success, ``1`` error or missing, ``2`` usage, ``78`` when the vault is
  sealed or OmniLink is unreachable (``jarvis-secret``'s "vault locked, retry later");
- a name not in the name map, or not granted, fails as an unapproved name does today;
- values appear only on stdout of ``get`` and ``batch-export`` and in the environment
  of ``run``'s command; errors and messages never contain a value or the token;
- a value is never an argument: ``set`` reads stdin or ``--from-file``;
- the token is the principal's OmniLink token, from the desktop keyring
  (``secret-tool``) where a session bus exists, otherwise a ``0400`` file. Never an
  environment variable or an argument.

The settings (OmniLink's URL, an optional CA file, where the token is) are in
``$OMNILINK_VAULT_HOME`` (default ``~/.config/omnilink-vault``).
"""
from __future__ import annotations

import argparse
import contextlib
import ipaddress
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

SEALED = 78
FLAT = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
ENV_NAME = FLAT
KEYRING = ("service", "omnilink-vault")
MAX_TOKEN = 4096
NOT_APPROVED = ("not_allowed", "not_mapped", "invalid", "approval_required")

JARVIS_USAGE = """Usage:
  jarvis-secret status SECRET_NAME
  jarvis-secret get SECRET_NAME
  jarvis-secret export-env SECRET_NAME
  jarvis-secret batch-status NAME [NAME...]
  jarvis-secret batch-export NAME [NAME...]

One vault unlock per invocation. Never spawns keepassxc-cli per secret.
(OmniLink Vault compatibility wrapper: prefer `omnilink vault`, and `omnilink vault run`.)
"""


class Exit(Exception):
    """Stop with this code; ``message`` (never a value or a token) goes to stderr."""

    def __init__(self, code: int, message: str | None = None):
        super().__init__(message)
        self.code, self.message = code, message


def error(message: str) -> Exit:
    return Exit(1, f"ERROR: {message}")


def unavailable(message: str = "OmniLink Vault is sealed or unreachable; retry later") -> Exit:
    return Exit(SEALED, f"FATAL: {message}")


# -- settings and the token ----------------------------------------------------------------------------------------

def home() -> Path:
    return Path(os.environ.get("OMNILINK_VAULT_HOME") or Path.home() / ".config" / "omnilink-vault")


def _check_private_dir(path: Path) -> Path:
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700:
        raise error(f"{path} must be a directory of this user with mode 0700")
    return path


def _private_dir(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return _check_private_dir(path)


def load_settings() -> dict:
    try:
        settings = json.loads((home() / "config.json").read_text())
    except FileNotFoundError:
        raise error("not logged in: run `omnilink vault login --url URL`") from None
    except (OSError, ValueError):
        raise error(f"{home() / 'config.json'} is not readable") from None
    if not isinstance(settings, dict) or not isinstance(settings.get("url"), str):
        raise error(f"{home() / 'config.json'} is not valid")
    return settings


def check_url(url: str) -> str:
    """OmniLink's secrets API: https, or http to loopback only (the token is sent)."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.path not in ("", "/") \
            or parts.query or parts.fragment or parts.username or parts.password:
        raise Exit(2, "ERROR: --url must be http(s)://HOST:PORT")
    if parts.scheme == "http":
        try:
            loopback = ipaddress.ip_address(parts.hostname).is_loopback
        except ValueError:
            loopback = parts.hostname == "localhost"
        if not loopback:
            raise Exit(2, "ERROR: plain http is refused off loopback: use https")
    return url.rstrip("/")


def _keyring_available() -> bool:
    return shutil.which("secret-tool") is not None and bool(os.environ.get("DBUS_SESSION_BUS_ADDRESS")) \
        and not os.environ["DBUS_SESSION_BUS_ADDRESS"].startswith("disabled")


def _keyring(args: list[str], stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["secret-tool", *args], input=stdin, capture_output=True, text=True, timeout=10,
                          check=False)


def store_token(settings: dict, token: str, store: str) -> str:
    """Keep the token in the keyring or a 0400 file; returns where."""
    if store in ("auto", "keyring") and _keyring_available():
        result = _keyring(["store", "--label=OmniLink vault token", *KEYRING, "url", settings["url"]], token)
        if result.returncode == 0:
            _remove_token_file()
            return "keyring"
        if store == "keyring":
            raise error("the desktop keyring refused the token")
    elif store == "keyring":
        raise error("no desktop keyring here (secret-tool and a session bus)")
    path = _private_dir(home()) / "token"
    _remove_token_file()
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o400)
    with os.fdopen(fd, "w") as handle:
        handle.write(token)
    return "file"


def _remove_token_file() -> None:
    with contextlib.suppress(FileNotFoundError):
        os.unlink(home() / "token")


def load_token(settings: dict) -> str:
    if settings.get("store") == "keyring":
        result = _keyring(["lookup", *KEYRING, "url", settings["url"]]) if _keyring_available() else None
        if result is None or result.returncode != 0 or not result.stdout.strip():
            raise error("no token in the desktop keyring: run `omnilink vault login`")
        return result.stdout.strip()
    directory = home()
    try:
        _check_private_dir(directory)
    except FileNotFoundError:
        raise error("not logged in: run `omnilink vault login`") from None
    path = directory / "token"
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        raise error("not logged in: run `omnilink vault login`") from None
    with os.fdopen(fd) as handle:
        st = os.fstat(handle.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o400:
            raise error(f"{path} must be this user's file with mode 0400")
        token = handle.read(MAX_TOKEN + 1).strip()
    if not token or len(token) > MAX_TOKEN:
        raise error(f"{path} does not hold a token")
    return token


# -- the API -------------------------------------------------------------------------------------------------------

class Client:
    def __init__(self, settings: dict, interface: str, token: str | None = None):
        import httpx
        self.settings, self.interface = settings, interface
        self.token = token if token is not None else load_token(settings)
        verify: object = True
        if settings.get("ca_file"):
            import ssl
            verify = ssl.create_default_context(cafile=settings["ca_file"])
        self.http = httpx.Client(base_url=settings["url"], verify=verify, timeout=15.0, trust_env=False)

    def call(self, operation: str, body: dict) -> dict:
        import httpx
        try:
            response = self.http.post(f"/api/v1/secrets/{operation}", content=json.dumps(body),
                                      headers={"Authorization": f"Bearer {self.token}",
                                               "Content-Type": "application/json",
                                               "X-OmniLink-Interface": self.interface})
        except httpx.HTTPError:
            raise unavailable("OmniLink is unreachable; retry later") from None
        try:
            data = response.json()
        except ValueError:
            data = {}
        if response.status_code == 401:
            raise error("the token was refused: run `omnilink vault login`")
        if response.status_code == 503:
            raise unavailable()
        if response.status_code != 200:
            raise Refused(data.get("error") if isinstance(data, dict) else None)
        return data

    def close(self) -> None:
        self.http.close()


class Refused(Exception):
    def __init__(self, outcome: str | None):
        super().__init__(outcome)
        self.outcome = outcome or "error"


def refusal(outcome: str, name: str | None = None) -> Exit:
    """The message for a refused request, in jarvis-secret's words where it has them.
    A held operation (5c.4) says so: the owner can approve it, then the same command
    runs once. Exit 1, as for an unapproved name."""
    if outcome == "approval_required":
        return error(f"approval required (held for the owner): {name}" if name is not None
                     else "approval required (held for the owner); retry after it is approved")
    if outcome in NOT_APPROVED and name is not None:
        return error(f"secret name is not approved: {name}")
    return error({"missing": f"secret missing: {name}", "rate_limited": "too many requests: the hourly limit "
                  "is reached", "suspended": "vault access is suspended for this principal",
                  "cas_mismatch": "the secret changed since it was read; read it and try again",
                  "not_allowed": "not allowed", "invalid": "invalid request"}.get(outcome, outcome))


def check_name(name: str) -> str:
    if not (FLAT.fullmatch(name) or name.startswith("secret/")) or len(name) > 600:
        raise error(f"secret name is not approved: {name}")
    return name


def outcomes(client: Client, names: list[str], *, values: bool) -> dict:
    """One API call for every name. Any unapproved name fails the whole command
    before anything is printed, as jarvis-secret validates first."""
    for name in names:
        check_name(name)
    try:
        result = client.call("get" if values else "status",
                             {"names": names, **({"strict": True} if values else {})})["names"]
    except Refused as exc:
        raise refusal(exc.outcome) from None
    for name in names:
        outcome = result.get(name, {}).get("outcome")
        if outcome in NOT_APPROVED:
            raise refusal(outcome, name)
        if outcome in ("sealed", "unavailable"):
            raise unavailable()
    return result


def shell_quote(value: str) -> str:
    """For ``export NAME="..."``: jarvis-secret's escaping (backslash, double quote,
    dollar), plus the backquote, which would run a command under ``eval``."""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$").replace("`", "\\`")


# -- the commands --------------------------------------------------------------------------------------------------

def cmd_status(client: Client, args) -> None:
    result = outcomes(client, [args.name], values=False)
    print(f"{args.name}={'PRESENT' if result[args.name]['outcome'] == 'ok' else 'MISSING'}")


def cmd_get(client: Client, args) -> None:
    result = outcomes(client, [args.name], values=True)
    entry = result[args.name]
    if entry.get("outcome") != "ok":
        raise error(f"secret missing: {args.name}")
    print(entry["value"])


def cmd_batch_status(client: Client, args) -> None:
    result = outcomes(client, args.names, values=False)
    for name in args.names:
        print(f"{name}={'PRESENT' if result[name]['outcome'] == 'ok' else 'MISSING'}")


def cmd_batch_export(client: Client, args) -> None:
    for name in args.names:
        if not ENV_NAME.fullmatch(name):
            raise Exit(2, f"ERROR: {name} is not a shell variable name: use a flat name, or `omnilink vault run`")
    result = outcomes(client, args.names, values=True)
    for name in args.names:
        if result[name].get("outcome") == "ok":
            print(f'export {name}="{shell_quote(result[name]["value"])}"')


def cmd_list(client: Client, args) -> None:
    try:
        names = client.call("list", {"prefix": args.prefix})["names"]
    except Refused as exc:
        raise refusal(exc.outcome) from None
    for name in names:
        print(name)


def cmd_meta(client: Client, args) -> None:
    check_name(args.name)
    try:
        meta = client.call("meta", {"name": args.name})
    except Refused as exc:
        raise refusal(exc.outcome, args.name) from None
    print(f"name={meta['name']}")
    print(f"version={meta['version']}")
    print(f"versions={','.join(map(str, meta['versions']))}")
    print(f"created={meta.get('created') or ''}")
    print(f"updated={meta.get('updated') or ''}")


def read_value(args) -> str:
    """The new value: from --from-file or stdin (a terminal: without echo). One
    trailing newline is dropped; nothing else is changed."""
    if args.from_file is not None:
        try:
            value = Path(args.from_file).read_text()
        except (OSError, UnicodeDecodeError):
            raise error(f"cannot read {args.from_file}") from None
    elif sys.stdin.isatty():
        import getpass
        value = getpass.getpass("Value (not echoed): ")
    else:
        value = sys.stdin.read()
    if value.endswith("\n"):
        value = value[:-1]
        if value.endswith("\r"):
            value = value[:-1]
    if not value.strip():
        raise error("the value is empty")
    return value


def cmd_set(client: Client, args) -> None:
    check_name(args.name)
    value = read_value(args)
    if args.create:
        cas = 0
    else:
        try:
            cas = client.call("meta", {"name": args.name})["version"]
        except Refused as exc:
            if exc.outcome == "missing":
                raise error(f"secret missing: {args.name} (use --create for a new secret)") from None
            raise refusal(exc.outcome, args.name) from None
    try:
        written = client.call("set", {"name": args.name, "value": value, "cas": cas})
    except Refused as exc:
        if exc.outcome == "cas_mismatch" and args.create:
            raise error(f"{args.name} already exists: omit --create to write a new version") from None
        raise refusal(exc.outcome, args.name) from None
    finally:
        del value
    print(f"{written['name']} version {written['version']}")


def cmd_delete(client: Client, args) -> None:
    check_name(args.name)
    try:
        deleted = client.call("delete", {"name": args.name})
    except Refused as exc:
        raise refusal(exc.outcome, args.name) from None
    print(f"{deleted['name']} deleted (the owner can recover it)")


def run_environment(client: Client, specs: list[str]) -> dict[str, str]:
    """``NAME`` (a flat name, also the variable) or ``VAR=NAME`` (any name)."""
    wanted: dict[str, str] = {}
    for spec in specs:
        variable, sep, name = spec.partition("=")
        if not sep:
            variable, name = spec, spec
        if not ENV_NAME.fullmatch(variable) or variable in wanted:
            raise Exit(2, f"ERROR: --name {spec}: give NAME or VAR=NAME, each variable once")
        wanted[variable] = name
    result = outcomes(client, sorted(set(wanted.values())), values=True)
    environment = {}
    for variable, name in wanted.items():
        if result[name].get("outcome") != "ok":
            raise error(f"secret missing: {name}")
        environment[variable] = result[name]["value"]
    return environment


def cmd_run(client: Client, args) -> None:
    command = args.argv[1:] if args.argv[:1] == ["--"] else args.argv
    if not command:
        raise Exit(2, "ERROR: give the command after --")
    if not args.name:
        raise Exit(2, "ERROR: give at least one --name")
    environment = {**os.environ, **run_environment(client, args.name)}
    client.close()
    sys.stdout.flush()
    try:
        os.execvpe(command[0], command, environment)       # no shell; the values never reach stdout
    except OSError:
        raise Exit(127, f"ERROR: cannot run {command[0]}") from None


def cmd_login(args) -> None:
    url = check_url(args.url)
    ca_file = None
    if args.ca_file is not None:
        ca_file = str(Path(args.ca_file).resolve())
        if not Path(ca_file).is_file():
            raise Exit(2, f"ERROR: no CA file {args.ca_file}")
    if sys.stdin.isatty():
        import getpass
        token = getpass.getpass("OmniLink token (not echoed): ").strip()
    else:
        token = sys.stdin.read(MAX_TOKEN + 2).strip()
    if not token or len(token) > MAX_TOKEN or any(ord(c) < 0x21 or ord(c) == 0x7f for c in token):
        raise error("no token on standard input")
    settings = {"url": url, **({"ca_file": ca_file} if ca_file else {})}
    client = Client(settings, "cli", token=token)
    try:
        who = client.call("whoami", {})
    except Refused as exc:
        raise refusal(exc.outcome) from None
    finally:
        client.close()
    _logout_quietly()
    settings["store"] = store_token(settings, token, args.store)
    del token
    target = _private_dir(home()) / "config.json"
    temporary = target.with_name(".config.json.tmp")
    temporary.write_text(json.dumps(settings, indent=2) + "\n")
    os.chmod(temporary, 0o600)
    os.replace(temporary, target)
    where = "the desktop keyring" if settings["store"] == "keyring" else f"{home() / 'token'} (0400)"
    print(f"logged in to {url} as {who['principal']}; the token is in {where}")
    if not who.get("usable"):
        print("warning: this principal has no vault access now (no backend identity, or suspended)",
              file=sys.stderr)


def _logout_quietly() -> bool:
    removed = False
    with contextlib.suppress(Exit):
        settings = load_settings()
        if settings.get("store") == "keyring" and _keyring_available():
            removed = _keyring(["clear", *KEYRING, "url", settings["url"]]).returncode == 0 or removed
    if (home() / "token").exists():
        _remove_token_file()
        removed = True
    with contextlib.suppress(FileNotFoundError):
        os.unlink(home() / "config.json")
        removed = True
    return removed


def cmd_logout(args) -> None:
    print("logged out" if _logout_quietly() else "not logged in")


# -- entry points --------------------------------------------------------------------------------------------------

class _Parser(argparse.ArgumentParser):
    def error(self, message):
        """Usage errors exit 2, as jarvis-secret's do. argparse's message is not shown:
        it quotes the arguments, and a value mistakenly given as one (``set NAME
        VALUE``) must not reach the terminal or a log."""
        self.print_usage(sys.stderr)
        raise Exit(2, "ERROR: invalid arguments (see --help); a value is never an argument")


def parser() -> argparse.ArgumentParser:
    p = _Parser(prog="omnilink vault", description="OmniLink Vault for principals: read and write the secrets "
                                                    "you are granted. Exit 78: sealed or unreachable.")
    commands = p.add_subparsers(dest="command", required=True, parser_class=_Parser)
    commands.add_parser("status", help="NAME=PRESENT or NAME=MISSING").add_argument("name")
    commands.add_parser("get", help="the value on stdout, nothing else").add_argument("name")
    commands.add_parser("export-env", help='export NAME="$(omnilink vault get NAME)" (read when evaluated)') \
        .add_argument("name")
    commands.add_parser("batch-status", help="one line per name, one call").add_argument("names", nargs="+")
    commands.add_parser("batch-export", help='export NAME="..." lines, shell-quoted, one call') \
        .add_argument("names", nargs="+")
    run = commands.add_parser("run", help="run a command with secrets in its environment (no shell, nothing "
                                          "printed); preferred over batch-export and eval")
    run.add_argument("--name", action="append", default=[], metavar="NAME|VAR=NAME")
    run.add_argument("argv", nargs=argparse.REMAINDER, metavar="-- COMMAND")
    commands.add_parser("list", help="the names below a prefix you may list") \
        .add_argument("prefix", help="secret/<project>/[<path>/]")
    commands.add_parser("meta", help="versions and times, never the value").add_argument("name")
    set_ = commands.add_parser("set", help="write a new version from stdin or --from-file, never an argument")
    set_.add_argument("name")
    set_.add_argument("--from-file", metavar="PATH")
    set_.add_argument("--create", action="store_true", help="a new secret (otherwise: a new version of the "
                                                            "current one, check-and-set)")
    commands.add_parser("delete", help="soft delete (the owner can recover it)").add_argument("name")
    login = commands.add_parser("login", help="store this principal's OmniLink token (read from stdin)")
    login.add_argument("--url", required=True, help="OmniLink's secrets API, e.g. https://omnilink.tailnet:8720")
    login.add_argument("--ca-file", help="a CA to trust for it (default: the system's)")
    login.add_argument("--store", choices=("auto", "keyring", "file"), default="auto")
    commands.add_parser("logout", help="remove the stored token")
    return p


def self_command() -> str:
    """How export-env's output calls this command back."""
    return os.path.abspath(sys.argv[0]) if sys.argv and os.sep in sys.argv[0] else \
        (shutil.which(Path(sys.argv[0]).name) if sys.argv and sys.argv[0] else None) or "omnilink"


def dispatch(args, interface: str, export_prefix: str) -> None:
    if args.command == "login":
        return cmd_login(args)
    if args.command == "logout":
        return cmd_logout(args)
    if args.command == "export-env" and not ENV_NAME.fullmatch(args.name):
        check_name(args.name)
        raise Exit(2, f"ERROR: {args.name} is not a shell variable name")
    client = Client(load_settings(), interface)
    try:
        if args.command == "export-env":
            # The name is checked now (unmapped or ungranted fails, as an unapproved name
            # did); the value is read only when the line is evaluated.
            outcomes(client, [args.name], values=False)
            print(f'export {args.name}="$({export_prefix} get {args.name})"')
            return None
        {"status": cmd_status, "get": cmd_get, "batch-status": cmd_batch_status, "batch-export": cmd_batch_export,
         "run": cmd_run, "list": cmd_list, "meta": cmd_meta, "set": cmd_set, "delete": cmd_delete}[args.command](
            client, args)
    finally:
        client.close()
    return None


def _finish(run) -> int:
    try:
        run()
    except Exit as exc:
        sys.stdout.flush()
        if exc.message:
            print(exc.message, file=sys.stderr)
        return exc.code
    except KeyboardInterrupt:
        return 130
    return 0


def main(argv: list[str] | None = None) -> int:
    """``omnilink vault ...``"""
    def run():
        args = parser().parse_args(argv)
        dispatch(args, "cli", f'"{self_command()}" vault')
    return _finish(run)


def jarvis_main(argv: list[str] | None = None) -> int:
    """``jarvis-secret``: the compatibility wrapper, with its five commands, output and
    exit codes. Temporary: removed once no audit record shows its use for 30 days."""
    argv = sys.argv[1:] if argv is None else argv

    def run():
        command = argv[0] if argv else ""
        if command not in ("status", "get", "export-env", "batch-status", "batch-export") \
                or (command in ("status", "get", "export-env") and len(argv) != 2) \
                or (command.startswith("batch-") and len(argv) < 2):
            print(JARVIS_USAGE, end="", file=sys.stderr)
            raise Exit(2)
        args = argparse.Namespace(command=command, name=argv[1], names=argv[1:])
        self = os.environ.get("JARVIS_SECRET") or self_command()
        dispatch(args, "jarvis-secret", f'"{self}"')
    return _finish(run)


def jarvis_entry() -> None:
    sys.exit(jarvis_main())
