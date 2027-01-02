"""Operator-owned JSON configuration; loopback-only gateway CLI.

Since 3a-3b the gateway serves from the SQLite registry: the JSON file is synced
into it at start-up and on every change, and every call goes through the core.
The database defaults to the configuration file's path with the suffix ``.db``.
"""
import argparse
import asyncio
import json
import re
import sqlite3
import sys
from pathlib import Path
from urllib.parse import urlsplit

from .auth import ConfigError, hash_token, new_token
from .config_sync import parse_config
from .identifiers import PRINCIPAL_ID

LOOPBACK = "127.0.0.1"


def port(text: str) -> int:
    """A TCP port to listen on: 1 to 65535. 0 (a random port) is refused, so each
    plane is always on the port the operator chose."""
    try:
        value = int(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("a port must be a number") from exc
    if not 1 <= value <= 65535:
        raise argparse.ArgumentTypeError("a port must be between 1 and 65535")
    return value


def configuration_mode(database: Path) -> str | None:
    """The database's configuration mode, read without opening it for writing; None
    if there is no database (or no mode yet), which is file mode."""
    if not database.exists():
        return None
    try:
        conn = sqlite3.connect(f"{database.resolve().as_uri()}?mode=ro", uri=True)
        try:
            row = conn.execute("SELECT mode FROM config_state WHERE id = 1").fetchone()
        finally:
            conn.close()
    except sqlite3.Error:
        return None
    return row[0] if row else None


_DNS_NAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+")


def check_exposure(bind: str, public_host: str | None, *, oauth: bool, tls: bool, mode: str | None) -> str | None:
    """Why this listener configuration may not start (6a), or None. Only the OAuth
    listener can leave loopback, and only with TLS, a public host name and a database
    in registry mode (no configuration file a remote change could race)."""
    import ipaddress
    try:
        address = ipaddress.ip_address(bind)
    except ValueError:
        return "--oauth-bind must be an IP address"
    if public_host is not None:
        if not _DNS_NAME.fullmatch(public_host.lower()):
            return "--public-host must be a DNS host name"
        if not tls:
            return "--public-host needs --tls-cert and --tls-key"
    if address.is_loopback:
        return None
    if not oauth:
        return "--oauth-bind needs --oauth-port: only the OAuth listener can leave loopback"
    if not tls:
        return "the OAuth listener binds off loopback only with TLS (--tls-cert and --tls-key)"
    if public_host is None:
        return "the OAuth listener binds off loopback only with --public-host (the name its clients use)"
    if mode != "registry":
        return "the OAuth listener binds off loopback only with a database in registry mode"
    return None


def check_secrets_bind(bind: str, *, tls: bool) -> str | None:
    """Why the secrets API (5c.1) may not listen here, or None: loopback, or with TLS a
    private address (RFC 1918, Tailscale's shared range, unique local IPv6); never a
    public address, so it is never reachable from the public route."""
    import ipaddress
    try:
        address = ipaddress.ip_address(bind)
    except ValueError:
        return "--secrets-bind must be an IP address"
    if address.is_loopback:
        return None
    if address.is_global or address.is_unspecified or address.is_multicast or address.is_link_local:
        return "--secrets-bind must be loopback or a private address: the secrets API is never public"
    if not tls:
        return "the secrets API binds off loopback only with TLS (--tls-cert and --tls-key)"
    return None


def default_database(config: Path) -> Path:
    return config.with_suffix(".db")


def main() -> None:
    if sys.argv[1:2] == ["vault"]:
        # OmniLink Vault for principals (5c.2): a client of the secrets API, not the gateway.
        from .vault_cli import main as vault_main
        sys.exit(vault_main(sys.argv[2:]))
    parser = argparse.ArgumentParser(description="OmniLink local gateway")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--database", type=Path,
                        help="the SQLite registry (default: the config path with suffix .db)")
    parser.add_argument("--port", type=port, default=8700)
    parser.add_argument("--admin-port", type=port,
                        help="the management API's loopback port (default: --port + 1)")
    parser.add_argument("--oauth-port", type=port,
                        help="also serve MCP with OAuth 2.1 on this loopback port (4a; off by default)")
    parser.add_argument("--oauth-redirect-host", action="append", default=[], metavar="HOST",
                        help="a host OAuth clients may redirect to over https (repeatable; loopback http is "
                             "always allowed)")
    parser.add_argument("--oauth-redirect-uri", action="append", default=[], metavar="URI",
                        help="an exact https redirect URI OAuth clients may register, for a host not allowed as a "
                             "whole with --oauth-redirect-host (repeatable)")
    parser.add_argument("--oauth-client-metadata-host", action="append", default=[], metavar="HOST",
                        help="a host whose OAuth Client ID Metadata Documents OmniLink fetches, for clients whose "
                             "client_id is such a document's https URL; their redirect URIs come from the "
                             "document (repeatable; off by default)")
    parser.add_argument("--oauth-principal-hint", action="append", default=[], metavar="HOST=PRINCIPAL",
                        help="on the consent page, preselect PRINCIPAL for a client whose redirect URI is on HOST "
                             "(repeatable; the administrator still confirms it)")
    parser.add_argument("--oauth-access-seconds", type=int, default=600,
                        help="OAuth access token lifetime in seconds (60 to 3600, default 600)")
    parser.add_argument("--grpc-port", type=port,
                        help="also serve the native gRPC front end on this loopback port (4d-2; off by default)")
    parser.add_argument("--oauth-bind", default=LOOPBACK, metavar="ADDRESS",
                        help="the OAuth listener's address (6a; default 127.0.0.1). Any other address needs "
                             "--tls-cert, --public-host and a database in registry mode; every other listener "
                             "stays on loopback")
    parser.add_argument("--public-host", metavar="NAME",
                        help="the DNS name remote clients use for the OAuth listener (6a): its issuer, and the "
                             "only Host it accepts besides loopback; needs --tls-cert")
    parser.add_argument("--public-port", type=port, metavar="PORT",
                        help="the port remote clients use with --public-host, when a proxy or tunnel in front "
                             "listens on another port than --oauth-port (default: --oauth-port; 443 is left out "
                             "of the issuer)")
    parser.add_argument("--tls-cert", type=Path,
                        help="serve every listener with TLS 1.3 only, with this PEM certificate chain (5c-2; "
                             "with --tls-key; read once, at start)")
    parser.add_argument("--tls-key", type=Path,
                        help="the PEM key for --tls-cert: a file of this user's, readable by no one else")
    parser.add_argument("--vault", type=Path, metavar="FILE",
                        help="the operator's vault file (OmniLink Vault, phase 5): {\"vault\": {...}}, the backend "
                             "address, pinned CA and AppRole files; enables vault credential references "
                             "(read once, at start). The stored logins' expiry is checked at start and every hour")
    parser.add_argument("--secrets-port", type=port, metavar="PORT",
                        help="serve the secrets API for principals (OmniLink Vault, phase 5c.1) on its own "
                             "listener; needs --vault. Never the data port, never the public route")
    parser.add_argument("--secrets-bind", default=LOOPBACK, metavar="ADDRESS",
                        help="the secrets API's address: loopback (the default) or, with TLS, a private "
                             "address such as a Tailscale IP; never a public one")
    parser.add_argument("--plugins", type=Path,
                        help="the operator's plugins file (5a-2): contained plugins and their approved hooks")
    parser.add_argument("--a2a-facade", action="store_true",
                        help="also offer A2A agents to MCP clients as four generic tools (4b; off by default)")
    parser.add_argument("--session-limit", type=int, default=64, metavar="N",
                        help="the most MCP sessions, and sessionless requests in progress, that one principal may "
                             "hold open together on each MCP listener (1 to 10000, default 64); one more gets "
                             "503 until one ends")
    parser.add_argument("--session-idle-seconds", type=float, default=1800.0, metavar="SECONDS",
                        help="end an MCP session after this long with no request in flight and no open stream "
                             "(1 to 604800, default 1800); the client then initializes again")
    parser.add_argument("--new-client-token", action="store_true",
                        help="print a new client token and the token_sha256 for its config entry")
    args = parser.parse_args()

    if args.new_client_token:
        token = new_token()
        print(f"token: {token}\ntoken_sha256: {hash_token(token)}")
        return
    if args.config is None and args.database is None:
        parser.error("--config is required (or --database for a database in registry mode)")
    if args.vault is not None:
        # Before the configuration is checked: a vault reference is refused at
        # registration unless the source is configured.
        from . import vault
        try:
            vault.configure(vault.load_file(args.vault))
        except vault.VaultConfigError as exc:
            sys.exit(f"Invalid --vault file: {exc}")
    database = args.database or default_database(args.config)

    if configuration_mode(database) != "registry":
        # File mode: the whole file is checked before the database is touched. In
        # registry mode the file is never read, even if --config is given.
        if args.config is None:
            sys.exit("--config is required: this database is in file mode")
        try:
            config = json.loads(args.config.read_text())
        except (OSError, ValueError) as exc:
            sys.exit(f"Configuration cannot be read: {type(exc).__name__}")
        if not isinstance(config, dict):
            sys.exit("Configuration must be a JSON object")
        if "allow_tools" in config:
            sys.exit("Top-level allow_tools was removed in Phase 2b; grant capabilities per "
                     'client under clients[].allow, for example ["mcp:<namespace>/<tool>"]')
        try:
            parse_config(config)            # every check before the database is touched
        except ConfigError as exc:
            sys.exit(f"Invalid configuration: {exc}")

    # Imported here so that --help and the checks above stay fast.
    from .core.store import StoreError
    from .front import build_front
    from .management import bind as bind_management, serve as serve_management
    from .runtime import Runtime, StartupError

    admin_port = args.admin_port if args.admin_port is not None else args.port + 1
    if admin_port > 65535:
        sys.exit("--admin-port is required when --port is 65535")
    if admin_port == args.port:
        sys.exit("--admin-port must differ from --port: the control plane has its own listener")

    from .sessions import SessionLimitError, SessionLimits
    try:
        session_limits = SessionLimits(args.session_limit, args.session_idle_seconds)
    except SessionLimitError as exc:
        sys.exit(f"--session-limit / --session-idle-seconds: {exc}")
    if args.grpc_port is not None and args.grpc_port in (args.port, admin_port, args.oauth_port):
        sys.exit("--grpc-port must differ from the other ports: it is a listener of its own")

    if args.secrets_port is not None:
        if args.vault is None:
            sys.exit("--secrets-port needs --vault: the secrets API reads and writes the vault")
        if args.secrets_port in (args.port, admin_port, args.oauth_port, args.grpc_port):
            sys.exit("--secrets-port must differ from the other ports: the secrets API is a listener of its own")

    if (args.tls_cert is None) != (args.tls_key is None):
        sys.exit("--tls-cert and --tls-key go together")
    http_tls = grpc_tls = None
    if args.tls_cert is not None:
        from .tls import TLSConfigError, listener_context
        try:
            # Checked and loaded once, before anything is bound: rotation is a restart.
            http_tls = listener_context(args.tls_cert, args.tls_key, alpn=("http/1.1",))
            grpc_tls = listener_context(args.tls_cert, args.tls_key, alpn=("h2",))
        except TLSConfigError as exc:
            sys.exit(f"OmniLink did not start: {exc}")

    if args.public_port is not None and not (args.public_host and args.oauth_port is not None):
        sys.exit("--public-port needs --public-host and --oauth-port: it is the port remote clients use "
                 "with the public name")
    try:
        exposure_problem = check_exposure(args.oauth_bind, args.public_host, oauth=args.oauth_port is not None,
                                          tls=http_tls is not None, mode=configuration_mode(database))
    except ValueError as exc:
        sys.exit(f"OmniLink did not start: {exc}")
    if exposure_problem:
        sys.exit(f"OmniLink did not start: {exposure_problem}")
    secrets_problem = check_secrets_bind(args.secrets_bind, tls=http_tls is not None) \
        if args.secrets_port is not None else None
    if secrets_problem:
        sys.exit(f"OmniLink did not start: {secrets_problem}")
    if args.public_host:
        from .tls import TLSConfigError, check_certificate_name
        try:
            check_certificate_name(args.tls_cert, args.public_host)        # 6a.1
        except TLSConfigError as exc:
            sys.exit(f"OmniLink did not start: {exc}")

    oauth_settings = None
    if args.oauth_port is not None:
        from .oauth import OAuthSettings, normal_redirect
        if args.oauth_port in (args.port, admin_port):
            sys.exit("--oauth-port must differ from --port and --admin-port: it is an isolated listener")
        if not 60 <= args.oauth_access_seconds <= 3600:
            sys.exit("--oauth-access-seconds must be between 60 and 3600")
        hosts = tuple(h.lower() for h in args.oauth_redirect_host)
        if any(not _DNS_NAME.fullmatch(h) for h in hosts):
            sys.exit("--oauth-redirect-host must be a DNS host name")
        uris = []
        for item in args.oauth_redirect_uri:
            parts = urlsplit(item)
            host = (parts.hostname or "").lower()
            if (parts.scheme.lower() != "https" or parts.username or parts.password or parts.fragment
                    or not _DNS_NAME.fullmatch(host)):
                sys.exit("--oauth-redirect-uri must be an https URI on a DNS host name, "
                         "with no credentials or fragment")
            uri = normal_redirect(item)
            if uri not in uris:
                uris.append(uri)
        metadata_hosts = tuple(dict.fromkeys(h.lower() for h in args.oauth_client_metadata_host))
        if any(not _DNS_NAME.fullmatch(h) for h in metadata_hosts):
            sys.exit("--oauth-client-metadata-host must be a DNS host name")
        hints = []
        for item in args.oauth_principal_hint:
            host, _, principal = item.partition("=")
            host = host.strip().lower()
            if not (re.fullmatch(r"[a-z0-9.:-]{1,253}", host) and PRINCIPAL_ID.fullmatch(principal.strip())):
                sys.exit("--oauth-principal-hint must be HOST=PRINCIPAL, for example chatgpt.com=chatgpt")
            if any(h == host for h, _ in hints):
                sys.exit(f"--oauth-principal-hint names {host} more than once")
            hints.append((host, principal.strip()))
        oauth_settings = OAuthSettings(args.oauth_port, hosts, redirect_uris=tuple(uris),
                                       client_metadata_hosts=metadata_hosts,
                                       access_seconds=args.oauth_access_seconds,
                                       principal_hints=tuple(hints),
                                       admin_port=admin_port, tls=http_tls is not None,
                                       public_host=args.public_host.lower() if args.public_host else None,
                                       public_port=args.public_port)

    try:
        admin_socket = bind_management(admin_port)
    except OSError as exc:
        sys.exit(f"OmniLink did not start: the management port {admin_port} is not available ({exc.strerror})")
    oauth_socket = None
    if oauth_settings is not None:
        try:
            oauth_socket = bind_management(oauth_settings.port, args.oauth_bind)
        except OSError as exc:
            admin_socket.close()
            sys.exit(f"OmniLink did not start: the OAuth port {oauth_settings.port} is not available "
                     f"({exc.strerror})")

    secrets_socket = None
    if args.secrets_port is not None:
        try:
            secrets_socket = bind_management(args.secrets_port, args.secrets_bind)
        except OSError as exc:
            admin_socket.close()
            if oauth_socket is not None:
                oauth_socket.close()
            sys.exit(f"OmniLink did not start: the secrets port {args.secrets_port} is not available "
                     f"({exc.strerror})")

    admin_oauth = None
    if oauth_settings is not None:
        from .management import AdminOAuth
        from .oauth import ADMIN_SCOPES, DASHBOARD_CLIENT
        admin_oauth = AdminOAuth(oauth_settings.issuer, oauth_settings.admin_resource, DASHBOARD_CLIENT,
                                 oauth_settings.dashboard_redirect, ADMIN_SCOPES)
    # Where the listeners are (7a): the Endpoints page, and the origin of hosted links.
    from .management import Endpoints
    endpoints = Endpoints(issuer=oauth_settings.issuer if oauth_settings is not None else None,
                          public=bool(oauth_settings is not None and oauth_settings.public_host),
                          scheme="https" if http_tls is not None else "http", data_port=args.port,
                          admin_port=admin_port, grpc_port=args.grpc_port,
                          redirect_hosts=oauth_settings.redirect_hosts if oauth_settings is not None else (),
                          redirect_uris=oauth_settings.redirect_uris if oauth_settings is not None else (),
                          client_metadata_hosts=(oauth_settings.client_metadata_hosts
                                                 if oauth_settings is not None else ()),
                          principal_hints=oauth_settings.principal_hints if oauth_settings is not None else ())

    async def serve() -> None:
        async with Runtime(args.config, database, a2a_facade=args.a2a_facade, plugins=args.plugins) as runtime:
            gateway = build_front(runtime)
            from .listeners import ConnectionGuard, limit_loop_logging, limit_server_logging
            # One connection budget for every HTTP listener: they share this process's
            # descriptors.
            guard = ConnectionGuard.for_process()
            limit_loop_logging(asyncio.get_running_loop())
            limit_server_logging()
            from .front import serve as serve_data
            planes = [asyncio.create_task(serve_data(gateway, args.port, host=LOOPBACK, tls=http_tls, guard=guard,
                                                     sessions=session_limits)),
                      asyncio.create_task(serve_management(runtime, sock=admin_socket, oauth=admin_oauth,
                                                           tls=http_tls, endpoints=endpoints, guard=guard))]
            if oauth_socket is not None:
                from .oauth import serve as serve_oauth
                planes.append(asyncio.create_task(serve_oauth(runtime, oauth_settings, oauth_socket, http_tls,
                                                              guard=guard, sessions=session_limits)))
            if args.grpc_port is not None:
                from .grpc_front import serve as serve_grpc
                planes.append(asyncio.create_task(serve_grpc(runtime, args.grpc_port, grpc_tls)))
            if secrets_socket is not None:
                from .secrets_api import serve as serve_secrets
                planes.append(asyncio.create_task(serve_secrets(runtime, secrets_socket, http_tls, guard=guard)))
            watching = None
            if args.vault is not None:
                # Not one of the planes: it never ends, and never stops the gateway.
                from .vault_expiry import shared as vault_logins
                watching = asyncio.create_task(vault_logins(runtime).watch(), name="omnilink-vault-logins")
            stopping = asyncio.create_task(guard.stopping.wait())
            try:
                done, _ = await asyncio.wait([*planes, stopping], return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    task.result()          # a listener that failed stops the gateway
            finally:
                # On a signal too, so that no listener takes calls while another is still stopping.
                for task in [*planes, stopping, *([watching] if watching is not None else [])]:
                    task.cancel()
                # With the listeners, not after them: they end their sessions, and a call in one
                # would be recorded as cancelled by its caller.
                await asyncio.gather(runtime.stop_calls(), *planes, return_exceptions=True)

    try:
        asyncio.run(serve())
    except (StartupError, StoreError) as exc:
        sys.exit(f"OmniLink did not start: {exc}")


if __name__ == "__main__":
    main()
