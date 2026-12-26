"""Per-principal upstream credentials, static.

An HTTP MCP upstream in ``principal`` credential mode has no credential of its own
for calls: each OmniLink principal's calls carry that principal's own credential
(for QuorumGit, its agent's bearer token), registered by the operator with
``omnilink-admin set-credential``. So the upstream can tell OmniLink's clients apart
and enforce its own rules for each.

- **Fail closed.** A principal with no active binding for the upstream's current
  revision, or whose secret cannot be read, is refused before anything is sent:
  never the upstream's or another principal's credential. Its tools are not listed
  to it either (the binding is a delegation contract, as ContextBridge's are).
- **Bound to the registration.** A binding is for one upstream revision; a changed
  upstream needs the credential set again.
- **Secrets stay out of the registry.** A row holds the binding (principal, upstream,
  revision, header, scheme, state) and where the secret is, exactly one of:
  ``secret_file``, a ``0600`` file in a ``0700`` directory beside the database,
  written by this module, read at use time with its ownership and mode checked,
  removed when the binding ends; or ``secret_ref`` (OmniLink Vault, phase 5.3), a
  reference to the principal's own vault path,
  ``omnilink/upstreams/<namespace>/principals/<principal>#<field>``, whose value is
  never read when the binding is set (only the reference is checked) and is read
  from the vault for each call, in its preflight. The audit log, listings and errors
  never carry a value.
- **A principal's own reference only.** A vault reference must name the bound
  principal's own path under the upstream's namespace, when it is set and again at
  the send boundary: a principal never receives another principal's secret, nor the
  upstream's shared one.
- **Discovery never uses a principal's credential**: the upstream's catalogue is the
  operator's pinned list (``catalogue``), as for ContextBridge.
- **Revocation is final**, and setting a credential again replaces the active one.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import stat
import uuid
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

from .core.registry import now
from .upstream import CredentialUnavailable, UpstreamError

PRINCIPAL = "principal"                  # the credential mode
MAX_SECRET = 8192
_HEADER = re.compile(r"[A-Za-z0-9-]{1,64}")
_SCHEME = re.compile(r"[A-Za-z]{1,32}")
_FORBIDDEN_HEADERS = frozenset({"host", "content-length", "content-type", "transfer-encoding", "connection",
                                "mcp-session-id", "mcp-protocol-version", "cookie"})


class CredentialError(ValueError):
    pass


def principal_mode(destination: dict) -> bool:
    return isinstance(destination, dict) and destination.get("transport") == "http" \
        and destination.get("credential_mode") == PRINCIPAL


def check_header(header: str, scheme: str | None) -> None:
    if not isinstance(header, str) or not _HEADER.fullmatch(header) or header.lower() in _FORBIDDEN_HEADERS:
        raise CredentialError("the header must be a header name, not one the transport sets")
    if scheme is not None and (not isinstance(scheme, str) or not _SCHEME.fullmatch(scheme)):
        raise CredentialError("the scheme must be a single word, for example Bearer")


def check_secret(secret: str) -> str:
    secret = secret.strip() if isinstance(secret, str) else ""
    if not secret:
        raise CredentialError("the credential is empty")
    if len(secret) > MAX_SECRET:
        raise CredentialError(f"the credential is longer than {MAX_SECRET} characters")
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in secret):
        raise CredentialError("the credential contains a control character or line break")
    return secret


class SecretFiles:
    """One ``0600`` file per binding in a ``0700`` directory beside the database."""

    def __init__(self, database: str | os.PathLike):
        # Absolute (links kept as named), so the stored path never depends on the working directory; files
        # are found by binding ID in this directory, never by a row's stored path, so a
        # database restored elsewhere uses its own (restored) secrets.
        self.directory = Path(os.path.abspath(os.fspath(database)) + ".credentials")

    def _ready(self) -> Path:
        self.directory.mkdir(mode=0o700, exist_ok=True)
        st = os.lstat(self.directory)
        if not stat.S_ISDIR(st.st_mode) or (hasattr(os, "getuid") and st.st_uid != os.getuid()) \
                or st.st_mode & 0o077:
            raise CredentialError(f"{self.directory} must be a directory of this user with mode 0700")
        return self.directory

    def path_for(self, binding_id: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{32}", binding_id):
            raise CredentialError("invalid binding ID")
        return self._ready() / binding_id

    def write(self, path: Path, secret: str) -> None:
        temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}")
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            with os.fdopen(fd, "w") as handle:
                handle.write(secret)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
        except BaseException:
            with suppress(OSError):
                os.unlink(temporary)
            raise

    def read(self, path: str | os.PathLike) -> str:
        """The secret, or UpstreamError (nothing is sent): missing, a link, another
        user's, readable by others, or not a usable value."""
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError as exc:
            raise UpstreamError("the principal's credential is not available") from exc
        with os.fdopen(fd) as handle:
            st = os.fstat(handle.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 \
                    or (hasattr(os, "getuid") and st.st_uid != os.getuid()):
                raise UpstreamError("the principal's credential file must be 0600 and this user's")
            value = handle.read(MAX_SECRET + 1)
        try:
            return check_secret(value)
        except CredentialError as exc:
            raise UpstreamError("the principal's credential is not usable") from exc

    def remove(self, path: str | os.PathLike) -> None:
        with suppress(OSError):
            os.unlink(path)


@dataclass(frozen=True)
class Binding:
    id: str
    principal_id: str
    upstream_id: str
    upstream_revision: int
    header: str
    scheme: str | None
    secret_file: str | None             # exactly one of secret_file and secret_ref
    secret_ref: str | None = None


def _row(row) -> Binding:
    return Binding(row["id"], row["principal_id"], row["upstream_id"], row["upstream_revision"], row["header"],
                   row["scheme"], row["secret_file"], row["secret_ref"])


def vault_reference(value: str, namespace: str, principal_id: str):
    """The principal's own vault reference (``omnilink/upstreams/<namespace>/
    principals/<principal>#<field>``), parsed, or CredentialError. Only the
    reference is checked: nothing is read."""
    from . import vault
    try:
        reference = vault.Reference.parse(value)
        reference.require_own(namespace, principal_id)
    except UpstreamError as exc:
        raise CredentialError(str(exc)) from exc
    return reference


@dataclass(frozen=True)
class PrincipalCredential:
    """One principal's credential as a request header, read at use time; never
    logged or echoed."""
    files: SecretFiles
    binding: Binding

    @property
    def vault(self) -> str | None:
        """The vault reference, for a vault binding: the transport then reads the
        value in its asynchronous preflight (``resolve``), not in ``headers``."""
        return self.binding.secret_ref

    def headers(self) -> dict[str, str]:
        if self.binding.secret_ref is not None:
            raise UpstreamError("a vault credential is read in the preflight, before the session")
        try:
            path = self.files.path_for(self.binding.id)
        except CredentialError as exc:
            raise UpstreamError("the principal's credential is not available") from exc
        return self._header(self.files.read(path))

    def require_own(self, namespace: str) -> None:
        """For a vault binding: the source is enabled and the reference is the bound
        principal's own path under this upstream, checked again at the send boundary.
        Raises CredentialUnavailable: nothing is sent."""
        if self.binding.secret_ref is None:
            return
        from . import vault
        if not vault.configured():
            raise CredentialUnavailable("vault credentials need the --vault file (omnilink and omnilink-admin)")
        try:
            vault_reference(self.binding.secret_ref, namespace, self.binding.principal_id)
        except CredentialError as exc:
            raise CredentialUnavailable("the principal's vault reference is not its own") from exc

    async def resolve(self, namespace: str) -> dict[str, str]:
        """The header, read now: for a vault binding, from the vault, in the call's
        preflight, before the upstream connection. Raises CredentialUnavailable (a
        VaultError for a vault failure, with its reason code) or UpstreamError."""
        if self.binding.secret_ref is None:
            return self.headers()
        from . import vault
        self.require_own(namespace)
        client = vault.client()
        if client is None:
            raise CredentialUnavailable("vault credentials need the --vault file (omnilink and omnilink-admin)")
        return self._header(await client.read(vault.Reference.parse(self.binding.secret_ref)))

    def _header(self, secret: str) -> dict[str, str]:
        return {self.binding.header: f"{self.binding.scheme} {secret}" if self.binding.scheme else secret}


class PrincipalCredentials:
    """The bindings of one database: lookups, setting and revocation. Safe to share
    within one process."""

    def __init__(self, store, audit, files: SecretFiles | None = None):
        self.store, self.audit = store, audit
        self.files = files or SecretFiles(store.path)

    def active(self, principal_id: str, upstream_id: str) -> Binding | None:
        row = self.store.query_one("SELECT * FROM principal_credentials WHERE principal_id = ? AND upstream_id = ?"
                                   " AND state = 'active'", (principal_id, upstream_id))
        return None if row is None else _row(row)

    def credential(self, principal_id: str, upstream_id: str, revision: int) -> PrincipalCredential:
        """The caller's own credential for this upstream revision, or UpstreamError:
        nothing is sent. Called at the send boundary, for every call."""
        binding = self.active(principal_id, upstream_id)
        if binding is None or binding.upstream_revision != revision:
            raise UpstreamError("no credential for this principal on this upstream")
        return PrincipalCredential(self.files, binding)

    def listing(self) -> list[dict]:
        """Every binding, never a value: a vault binding shows its reference (which is
        not a secret), a file binding only that it is one."""
        return [{"id": r["id"], "principal": r["principal_id"], "upstream_id": r["upstream_id"],
                 "upstream_revision": r["upstream_revision"], "header": r["header"], "scheme": r["scheme"],
                 "source": "file" if r["secret_ref"] is None else "vault",
                 "reference": None if r["secret_ref"] is None else f"vault:{r['secret_ref']}",
                 "state": r["state"], "reason": r["reason"], "set_by": r["set_by"], "created_at": r["created_at"]}
                for r in self.store.query("SELECT * FROM principal_credentials ORDER BY created_at")]

    def set(self, principal_id: str, upstream, secret: str, *, header: str = "Authorization",
            scheme: str | None = "Bearer", set_by: str | None = None) -> str:
        """Record a principal's credential for the upstream's current revision,
        replacing any active one. Returns the binding ID."""
        self._check(upstream, header, scheme)
        secret = check_secret(secret)
        binding_id = uuid.uuid4().hex
        path = self.files.path_for(binding_id)
        self.files.write(path, secret)
        try:
            self._bind(binding_id, principal_id, upstream, header, scheme, set_by, secret_file=str(path))
        except BaseException:
            self.files.remove(path)
            raise
        return binding_id

    def set_reference(self, principal_id: str, upstream, reference: str, *, header: str = "Authorization",
                      scheme: str | None = "Bearer", set_by: str | None = None, authorize=None) -> str:
        """Record a vault reference as a principal's credential for the upstream's
        current revision, replacing any active one. Only the reference is checked
        (the source enabled, the syntax, the principal's own path): the value is not
        read now. Returns the binding ID."""
        from . import vault
        self._check(upstream, header, scheme)
        if not vault.configured():
            raise CredentialError("vault credentials need the --vault file (omnilink and omnilink-admin)")
        reference = str(vault_reference(reference, upstream.namespace, principal_id))
        binding_id = uuid.uuid4().hex
        self._bind(binding_id, principal_id, upstream, header, scheme, set_by, secret_ref=reference,
                   authorize=authorize)
        return binding_id

    @staticmethod
    def _check(upstream, header: str, scheme: str | None) -> None:
        if not principal_mode(upstream.destination):
            raise CredentialError(f"{upstream.namespace} does not take per-principal credentials "
                                  "(credential_mode is not principal)")
        check_header(header, scheme)

    def _bind(self, binding_id: str, principal_id: str, upstream, header: str, scheme: str | None,
              set_by: str | None, *, secret_file: str | None = None, secret_ref: str | None = None,
              authorize=None) -> None:
        replaced = None
        with self.store.transaction() as conn:
            if authorize is not None:
                authorize(conn)             # the management API's re-check (5b.3), before anything changes
            if conn.execute("SELECT 1 FROM principals WHERE id = ?", (principal_id,)).fetchone() is None:
                raise CredentialError(f"no principal {principal_id!r}")
            previous = conn.execute("SELECT id, secret_file FROM principal_credentials WHERE principal_id = ?"
                                    " AND upstream_id = ? AND state = 'active'",
                                    (principal_id, upstream.id)).fetchone()
            if previous is not None:
                conn.execute("UPDATE principal_credentials SET state = 'revoked', reason = 'replaced',"
                             " updated_at = ? WHERE id = ?", (now(), previous["id"]))
                replaced = previous["id"] if previous["secret_file"] else None
            conn.execute("INSERT INTO principal_credentials (id, principal_id, upstream_id, upstream_revision,"
                         " header, scheme, secret_file, secret_ref, state, set_by, created_at, updated_at)"
                         " VALUES (?,?,?,?,?,?,?,?, 'active', ?, ?, ?)",
                         (binding_id, principal_id, upstream.id, upstream.revision, header, scheme, secret_file,
                          secret_ref, set_by, now(), now()))
            # A binding decides visibility (its contract): the policy revision moves,
            # so no cached listing outlives it (5b).
            conn.execute("UPDATE policy_state SET revision = revision + 1 WHERE id = 1")
            self.audit.write(conn, "credential.set", principal_id=principal_id, upstream_id=upstream.id,
                             credential=binding_id, source="file" if secret_ref is None else "vault",
                             admin_id=set_by)
        if replaced:
            self.files.remove(self.files.path_for(replaced))

    def revoke(self, binding_id: str, reason: str, *, by: str | None = None, authorize=None) -> bool:
        """Revoke an active binding. ``authorize(conn)``, when given, runs inside the
        transaction before anything changes (the management API's re-check, 7a)."""
        with self.store.transaction() as conn:
            row = conn.execute("SELECT * FROM principal_credentials WHERE id = ? AND state = 'active'",
                               (binding_id,)).fetchone()
            if row is None:
                return False
            if authorize is not None:
                authorize(conn)
            conn.execute("UPDATE principal_credentials SET state = 'revoked', reason = ?, updated_at = ?"
                         " WHERE id = ?", (reason[:100], now(), binding_id))
            conn.execute("UPDATE policy_state SET revision = revision + 1 WHERE id = 1")     # see set
            self.audit.write(conn, "credential.revoked", principal_id=row["principal_id"],
                             upstream_id=row["upstream_id"], credential=binding_id, reason=reason[:100],
                             admin_id=by)
        if row["secret_file"]:
            self.files.remove(self.files.path_for(binding_id))
        return True


class CredentialContract:
    """The delegation contract for a ``principal``-mode upstream: a principal may
    see and call its tools only with an active binding for the current revision."""

    def __init__(self, store, upstream_id: str, revision: int):
        self.store, self.upstream_id, self.revision = store, upstream_id, revision

    def permits(self, principal_id: str, capability_id: str) -> bool:
        row = self.store.query_one("SELECT upstream_revision FROM principal_credentials WHERE principal_id = ?"
                                   " AND upstream_id = ? AND state = 'active'", (principal_id, self.upstream_id))
        return row is not None and row["upstream_revision"] == self.revision


def contract_for(store, upstream_id: str, revision: int, destination_json: str):
    if principal_mode(json.loads(destination_json)):
        return CredentialContract(store, upstream_id, revision)
    return None
