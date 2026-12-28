"""Dedicated connector framework, manifest validation, attribution, and fenced retirement (Phase C0).

Implements the core Phase C0 deliverables specified in ``docs/dedicated-connectors.md``:

- Declarative v1 manifest validation against ``src/omnilink/connector_schemas/v1/manifest.schema.json``
  (byte-identical to ``connectors/spec/v1/manifest.schema.json``).
- Connector instance staging anchored on existing ``principals`` and migration 11 identity
  records (``provider_accounts``, ``client_registrations``, ``identity_associations``), with
  ``principal_ownership`` (``dedicated`` vs. ``shared_legacy``) and unconditional one-active-
  instance-per-principal uniqueness.
- Explicit legacy OAuth grant attribution (``connector_instance_grants``) based solely on
  immutable grant/client metadata — never untrusted DCR ``client_name``.
- Crash-safe, lease-fenced, concurrency-safe two-phase retirement:
  - Phase 1: atomic SQLite ``BEGIN IMMEDIATE`` authority cutover with zero disk or network I/O.
  - Phase 2: single shared ``RetirementReconciler`` holding a non-reentrant per-task lock
    across all four stages (SQLite lease acquisition, pre-I/O lease/dependency/state
    validation, bounded external I/O, and fenced SQLite completion commit verifying
    ``lease_token``, ``lease_epoch``, ``leased_until``, and ``rowcount == 1``).
  - Offline reconciliation requires exclusive ``InstanceLock`` (``<database>.lock``).
"""
from __future__ import annotations

import asyncio
import importlib.resources
import json
import logging
import os
import re
import secrets
import sqlite3
import stat
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable
from urllib.parse import urlsplit

import jsonschema

from .contextbridge import DelegationError, Delegations, is_contextbridge
from .core.lock import InstanceLock
from .core.registry import PRINCIPAL_ID, Registry, RegistryError, now
from .core.store import Store
from .principal_credentials import PrincipalCredentials

_log = logging.getLogger("omnilink.connectors")

OWNERSHIPS = frozenset({"dedicated", "shared_legacy"})
INSTANCE_AUTH_MODES = frozenset({"oauth2_pkce", "static_bearer"})
ACTIVE_INSTANCE_STATES = frozenset({"staged", "pending_consent", "active", "degraded", "outdated"})
RETIRING_INSTANCE_STATES = frozenset({"retiring", "retiring_pending_file_removal"})
INSTANCE_STATES = ACTIVE_INSTANCE_STATES | RETIRING_INSTANCE_STATES | frozenset({"retired"})
TERMINAL_TASK_STATES = frozenset({"done", "acknowledged"})

DEFAULT_LEASE_SECONDS = 60.0
DEFAULT_SAFETY_MARGIN = 5.0
DEFAULT_MAX_ATTEMPTS = 5

_CONNECTOR_ID = re.compile(r"^[a-z][a-z0-9-]{1,63}$")
_SEMVER = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$")
_REASON = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_UUID_HEX = re.compile(r"^[0-9a-f]{32}$")
_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")

_SCHEMA_CACHE: dict[str, Any] | None = None
_VALIDATOR_CACHE: jsonschema.Draft202012Validator | None = None


class ConnectorError(ValueError):
    """Base error for connector validation, staging, attribution, and retirement."""


class ConnectorManifestError(ConnectorError):
    """A connector manifest failed schema or security validation."""


class ConnectorNotFoundError(ConnectorError):
    """The named connector instance or retirement task does not exist."""


class ConnectorConflictError(ConnectorError):
    """A uniqueness, ownership, or state precondition refused the operation."""


@dataclass(frozen=True)
class ReconcileHooks:
    """Optional async fault-injection hooks used by qualification tests (CG-6a, CG-6b)."""
    after_claim: Callable[[str, int, str], Awaitable[None]] | None = None
    before_io: Callable[[str, int, str], Awaitable[None]] | None = None
    before_commit: Callable[[str, int, str, str], Awaitable[None]] | None = None


# -- manifest schema & validation (CG-1) --------------------------------------------------------------------

def manifest_schema_bytes() -> bytes:
    """Raw UTF-8 bytes of the packaged v1 connector manifest JSON Schema."""
    return importlib.resources.files("omnilink.connector_schemas.v1").joinpath("manifest.schema.json").read_bytes()


def manifest_schema() -> dict[str, Any]:
    global _SCHEMA_CACHE
    if _SCHEMA_CACHE is None:
        _SCHEMA_CACHE = json.loads(manifest_schema_bytes().decode("utf-8"))
    return _SCHEMA_CACHE


def _manifest_validator() -> jsonschema.Draft202012Validator:
    global _VALIDATOR_CACHE
    if _VALIDATOR_CACHE is None:
        schema = manifest_schema()
        jsonschema.Draft202012Validator.check_schema(schema)
        _VALIDATOR_CACHE = jsonschema.Draft202012Validator(schema)
    return _VALIDATOR_CACHE


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ConnectorManifestError(f"duplicate key in manifest: {key!r}")
        obj[key] = value
    return obj


def _reject_constant(token: str) -> Any:
    raise ConnectorManifestError(f"non-standard JSON constant in manifest: {token}")


def validate_manifest(data: Any) -> dict[str, Any]:
    """Validate a declarative v1 connector manifest strictly against the JSON Schema
    and transport/path safety invariants. Returns a JSON-cloned dict on success."""
    if not isinstance(data, dict):
        raise ConnectorManifestError("manifest must be a JSON object")
    validator = _manifest_validator()
    errors = sorted(validator.iter_errors(data), key=lambda e: list(e.path))
    if errors:
        err = errors[0]
        where = ".".join(str(p) for p in err.path) or "<root>"
        raise ConnectorManifestError(f"manifest invalid at {where}: {err.message}")

    # Strict semantic guards beyond regexes (no wildcards, no dot segments, valid HTTPS URIs).
    for uri in data.get("canonical_redirect_uris") or ():
        if "*" in uri or "@" in uri or "#" in uri:
            raise ConnectorManifestError(f"forbidden character in canonical_redirect_uri: {uri!r}")
        parsed = urlsplit(uri)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
            raise ConnectorManifestError(f"canonical_redirect_uri must be strict HTTPS without userinfo/fragment: {uri!r}")
        if not _HOST_RE.fullmatch(parsed.hostname):
            raise ConnectorManifestError(f"invalid hostname in canonical_redirect_uri: {parsed.hostname!r}")
        if parsed.port is not None and not (1 <= parsed.port <= 65535):
            raise ConnectorManifestError(f"invalid port in canonical_redirect_uri: {parsed.port!r}")

    for field_name in ("canonical_redirect_hosts", "client_metadata_hosts"):
        for host in data.get(field_name) or ():
            if "*" in host or not _HOST_RE.fullmatch(host):
                raise ConnectorManifestError(f"invalid host in {field_name}: {host!r}")

    skill_bundle = data.get("skill_bundle")
    if isinstance(skill_bundle, dict):
        ref = skill_bundle["ref"]
        parts = ref.split("/")
        if ref.startswith("/") or ref.endswith("/") or any(p in ("", ".", "..") for p in parts) or "*" in ref:
            raise ConnectorManifestError(f"unsafe skill_bundle.ref: {ref!r}")

    return json.loads(json.dumps(data))


def load_manifest(path: str | os.PathLike) -> dict[str, Any]:
    """Read and strictly validate a v1 connector manifest JSON file."""
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ConnectorManifestError(f"could not read manifest {path}: {exc}") from exc
    try:
        parsed = json.loads(raw, object_pairs_hook=_no_duplicate_keys, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise ConnectorManifestError(f"invalid JSON in manifest: {exc}") from exc
    return validate_manifest(parsed)


# -- internal helpers ---------------------------------------------------------------------------------------

def _new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex}"


def _check_reason(reason: str) -> str:
    if not isinstance(reason, str) or not _REASON.fullmatch(reason):
        raise ConnectorError("reason must match [a-z0-9][a-z0-9_.-]{0,63}")
    return reason


async def _shielded_to_thread(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Run ``fn`` on a worker thread and never return/propagate ``CancelledError`` until
    the worker thread has actually finished, so locks and SQLite stores are never released
    while a thread still holds or mutates them (C0-R03)."""
    task = asyncio.create_task(asyncio.to_thread(fn, *args, **kwargs))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        try:
            await task
        except BaseException:
            pass
        raise


def _owned_secret_roots(store_path: str | os.PathLike) -> tuple[Path, Path]:
    base = os.path.abspath(os.fspath(store_path))
    return Path(base + ".credentials"), Path(base + ".delegations")


def _open_owned_secret_dir(root: Path) -> int:
    """Open an owned secret directory without following symlinks and verify it is a
    real ``0700`` directory owned by this user (C0-R04).

    Raises ``FileNotFoundError`` if the directory does not exist, or ``ConnectorError``
    if ``root`` is a symlink, not a directory, owned by another user, or accessible to
    group/others."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(root, flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise ConnectorError(f"owned secret directory {root} is not a valid non-symlink directory") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise ConnectorError(f"owned secret directory {root} is not a directory")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise ConnectorError(f"owned secret directory {root} is not owned by this user")
        if st.st_mode & 0o077:
            raise ConnectorError(f"owned secret directory {root} must have mode 0700")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _resolve_owned_secret_path(store_path: str | os.PathLike, target_ref: str) -> tuple[Path, str, str, str]:
    """Verify ``target_ref`` points strictly to an immutable 32-hex UUID regular file
    inside a non-symlink, ``0700``, user-owned ``<database>.credentials/`` (``<uuid>``)
    or ``<database>.delegations/`` (``<uuid>.json``) directory — never a symlinked
    directory, symlinked file, traversal, or another filename such as ``vault-approvals.key``.

    Returns ``(root_dir, filename, kind, binding_id)``."""
    if not isinstance(target_ref, str) or not target_ref or "\x00" in target_ref:
        raise ConnectorError("invalid secret file target reference")
    cred_dir, del_dir = _owned_secret_roots(store_path)
    candidate = Path(target_ref)
    if not candidate.is_absolute() or ".." in candidate.parts:
        raise ConnectorError("secret file target must be an absolute normalized path")
    name = candidate.name
    parent_abs = os.path.abspath(os.fspath(candidate.parent))
    if parent_abs == os.path.abspath(os.fspath(cred_dir)):
        if not _UUID_HEX.fullmatch(name):
            raise ConnectorError("credential secret file target must name an immutable UUID file")
        root_dir, kind, binding_id = cred_dir, "credential", name
    elif parent_abs == os.path.abspath(os.fspath(del_dir)):
        if not (name.endswith(".json") and _UUID_HEX.fullmatch(name[:-5])):
            raise ConnectorError("delegation token file target must name an immutable <uuid>.json file")
        root_dir, kind, binding_id = del_dir, "delegation", name[:-5]
    else:
        raise ConnectorError("secret file target escapes owned credential/delegation directories")

    # Validate the directory itself via O_NOFOLLOW | O_DIRECTORY + fstat, and lstat the leaf via dir_fd.
    try:
        dir_fd = _open_owned_secret_dir(root_dir)
    except FileNotFoundError:
        return root_dir, name, kind, binding_id
    try:
        try:
            st = os.lstat(name, dir_fd=dir_fd)
        except FileNotFoundError:
            return root_dir, name, kind, binding_id
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ConnectorError("secret file target must be a regular file, not a symlink")
    finally:
        os.close(dir_fd)
    return root_dir, name, kind, binding_id


def _grant_summary(row: sqlite3.Row) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    if row["client_metadata"]:
        try:
            parsed = json.loads(row["client_metadata"])
            if isinstance(parsed, dict):
                meta = parsed
        except Exception:
            meta = {}
    return {
        "grant_id": row["id"],
        "oauth_client_id": row["client_id"],
        "redirect_uris": list(meta.get("redirect_uris") or []),
        "scopes": json.loads(row["scopes"]),
        "resource": row["resource"],
        "approved_by": row["approved_by"],
        "created_at": row["created_at"],
        # Informational only; untrusted self-reported client metadata is never used for attribution.
        "untrusted_client_name": meta.get("client_name") if isinstance(meta.get("client_name"), str) else None,
    }


def _instance_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "connector_id": row["connector_id"],
        "installed_version": row["installed_version"],
        "principal_id": row["principal_id"],
        "principal_ownership": row["principal_ownership"],
        "provider_account_id": row["provider_account_id"],
        "client_registration_id": row["client_registration_id"],
        "oauth_grant_id": row["oauth_grant_id"],
        "auth_mode": row["auth_mode"],
        "state": row["state"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "retired_at": row["retired_at"],
        "retired_reason": row["retired_reason"],
    }


def _task_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "task_id": row["task_id"],
        "connector_instance_id": row["connector_instance_id"],
        "task_kind": row["task_kind"],
        "target_ref": row["target_ref"],
        "depends_on_task_id": row["depends_on_task_id"],
        "status": row["status"],
        "lease_epoch": row["lease_epoch"],
        "lease_token": row["lease_token"],
        "leased_until": row["leased_until"],
        "attempts": row["attempts"],
        "last_error_code": row["last_error_code"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


# -- shared RetirementReconciler (CG-6a, CG-6b) -------------------------------------------------------------

class RetirementReconciler:
    """Single shared reconciler owned by ``Runtime`` (or offline CLI under ``InstanceLock``).

    Every reconciliation entry point in a process — immediate post-commit Phase 2,
    on-demand ``reconcile_instance``, startup ``reconcile_all``, background sweeps,
    and ``acknowledge_task`` — shares this instance and contends on ``_task_locks[task_id]``
    continuously across all four stages:

    1. SQLite lease acquisition (monotonic ``lease_epoch + 1``).
    2. Pre-I/O lease, dependency, and revoked-binding validation inside ``Store.snapshot()``.
    3. Bounded external I/O (upstream RFC 7009 under ``Delegations.pair_lock`` + ``lock``
       or owned UUID secret-file unlink with ``O_NOFOLLOW`` / ``lstat`` safety).
    4. Fenced SQLite completion/failure commit requiring matching
       ``(lease_token, lease_epoch, leased_until > now)`` and verifying ``rowcount == 1``.
    """

    def __init__(self, store: Store, registry: Registry, delegations: Delegations | None = None,
                 credentials: PrincipalCredentials | None = None, *,
                 lease_seconds: float = DEFAULT_LEASE_SECONDS,
                 safety_margin: float = DEFAULT_SAFETY_MARGIN,
                 max_attempts: int = DEFAULT_MAX_ATTEMPTS,
                 clock: Callable[[], float] = time.time,
                 hooks: ReconcileHooks | None = None):
        self.store = store
        self.registry = registry
        self.audit = registry.audit
        self.delegations = delegations if delegations is not None else Delegations(store, registry.audit)
        self.credentials = credentials if credentials is not None else PrincipalCredentials(store, registry.audit)
        self.lease_seconds = float(lease_seconds)
        self.safety_margin = float(safety_margin)
        self.max_attempts = int(max_attempts)
        self._clock = clock
        self.hooks = hooks
        self._task_locks: dict[str, asyncio.Lock] = {}

    def task_lock(self, task_id: str) -> asyncio.Lock:
        lock = self._task_locks.get(task_id)
        if lock is None:
            lock = self._task_locks[task_id] = asyncio.Lock()
        return lock

    # -- stage 1: SQLite lease acquisition ------------------------------------------------------------------

    def _claim_task(self, task_id: str) -> tuple[dict[str, Any], str, int, float] | None:
        now_wall = self._clock()
        lease_token = secrets.token_hex(16)
        leased_until = now_wall + self.lease_seconds
        stamp = now()
        with self.store.transaction() as conn:
            cur = conn.execute(
                """
                UPDATE connector_retirement_tasks
                   SET status = 'in_progress',
                       lease_epoch = lease_epoch + 1,
                       lease_token = ?,
                       leased_until = ?,
                       attempts = attempts + 1,
                       updated_at = ?
                 WHERE task_id = ?
                   AND (depends_on_task_id IS NULL OR EXISTS (
                        SELECT 1 FROM connector_retirement_tasks p
                         WHERE p.task_id = connector_retirement_tasks.depends_on_task_id
                           AND p.status IN ('done', 'acknowledged')))
                   AND (
                       status = 'pending'
                       OR (status = 'failed'
                           AND COALESCE(last_error_code, '') NOT IN ('token_file_missing', 'ol01_not_sent')
                           AND attempts < ?)
                       OR (status = 'in_progress' AND leased_until <= ?)
                   )
                """,
                (lease_token, leased_until, stamp, task_id, self.max_attempts, now_wall),
            )
            if cur.rowcount != 1:
                return None
            row = conn.execute("SELECT * FROM connector_retirement_tasks WHERE task_id = ?", (task_id,)).fetchone()
            return _task_dict(row), lease_token, int(row["lease_epoch"]), float(row["leased_until"])

    # -- stage 2: pre-I/O lease, dependency & revoked-binding validation ------------------------------------

    def _validate_before_io(self, task_id: str, lease_token: str, lease_epoch: int) -> tuple[bool, str | None]:
        now_wall = self._clock()
        with self.store.snapshot() as conn:
            row = conn.execute("SELECT * FROM connector_retirement_tasks WHERE task_id = ?", (task_id,)).fetchone()
            if row is None:
                return False, "task_missing"
            if row["status"] != "in_progress":
                return False, "not_in_progress"
            if row["lease_token"] != lease_token or int(row["lease_epoch"]) != lease_epoch:
                return False, "lease_superseded"
            if row["leased_until"] is None or float(row["leased_until"]) <= now_wall + self.safety_margin:
                return False, "lease_expired"
            if row["depends_on_task_id"] is not None:
                parent = conn.execute("SELECT status FROM connector_retirement_tasks WHERE task_id = ?",
                                      (row["depends_on_task_id"],)).fetchone()
                if parent is None or parent["status"] not in TERMINAL_TASK_STATES:
                    return False, "dependency_not_terminal"
            kind = row["task_kind"]
            target_ref = row["target_ref"]
            if kind == "upstream_rfc7009_revoke":
                del_row = conn.execute("SELECT state FROM delegations WHERE id = ?", (target_ref,)).fetchone()
                if del_row is None or del_row["state"] != "revoked":
                    return False, "binding_not_revoked"
            elif kind == "delete_secret_file":
                try:
                    _, _, file_kind, binding_id = _resolve_owned_secret_path(self.store.path, target_ref)
                except ConnectorError:
                    return False, "unsafe_target_path"
                table = "principal_credentials" if file_kind == "credential" else "delegations"
                binding_row = conn.execute(f"SELECT state FROM {table} WHERE id = ?", (binding_id,)).fetchone()
                if binding_row is None or binding_row["state"] != "revoked":
                    return False, "binding_not_revoked"
            else:
                return False, "unknown_task_kind"
        return True, None

    # -- stage 3: bounded external I/O ----------------------------------------------------------------------

    async def _exec_upstream_revoke(self, task: dict[str, Any]) -> tuple[str, str | None]:
        delegation_id = task["target_ref"]
        del_row = await _shielded_to_thread(
            self.store.query_one, "SELECT * FROM delegations WHERE id = ?", (delegation_id,))
        if del_row is None:
            return "failed", "delegation_missing"
        if del_row["state"] != "revoked":
            return "failed", "binding_not_revoked"

        principal_id = del_row["principal_id"]
        upstream_id = del_row["upstream_id"]
        upstream_revision = int(del_row["upstream_revision"])
        oauth_client_id = del_row["oauth_client_id"]

        async with self.delegations.pair_lock(principal_id, upstream_id):
            async with self.delegations.lock(delegation_id):
                # Read the 0600 delegation token file with O_NOFOLLOW; never copy secrets into SQLite.
                token_path = self.delegations.files.path_for(delegation_id)
                if not os.path.lexists(token_path):
                    return "failed", "token_file_missing"
                try:
                    tokens = await _shielded_to_thread(self.delegations.files.read, token_path)
                except FileNotFoundError:
                    return "failed", "token_file_missing"
                except DelegationError as exc:
                    msg = str(exc).lower()
                    if "not available" in msg or not os.path.lexists(token_path):
                        return "failed", "token_file_missing"
                    return "failed", "token_file_unreadable"
                except OSError:
                    return "failed", "token_file_unreadable"

                refresh_token = tokens.get("refresh_token") if isinstance(tokens, dict) else None
                if not isinstance(refresh_token, str) or not refresh_token:
                    return "failed", "token_file_missing"

                try:
                    upstream = await _shielded_to_thread(self.registry.get_upstream, upstream_id)
                except RegistryError:
                    upstream = None

                # OL-01: Delegations.revoke_grant verifies exact upstream.id, upstream.revision,
                # and is_contextbridge(upstream.destination) before sending RFC 7009.
                # An OL-01 not_sent outcome MUST stay in non-retriable failed attention state (C0-R02),
                # keeping delete_secret_file blocked until an operator records audited acknowledgment.
                outcome = await self.delegations.revoke_grant(
                    principal_id, upstream_id, upstream_revision, oauth_client_id,
                    refresh_token, upstream, delegation_id=delegation_id)
                if outcome == "confirmed":
                    return "done", None
                if outcome == "not_sent":
                    return "failed", "ol01_not_sent"
                return "failed", "upstream_revoke_unconfirmed"

    def _exec_delete_secret_file(self, task: dict[str, Any]) -> tuple[str, str | None]:
        """Unlink the revoked binding's immutable UUID file via directory-relative ``dir_fd``
        operations after validating directory ownership, mode, and non-symlink invariants (C0-R04)."""
        try:
            root_dir, name, _, _ = _resolve_owned_secret_path(self.store.path, task["target_ref"])
        except ConnectorError:
            return "failed", "unsafe_target_path"
        try:
            dir_fd = _open_owned_secret_dir(root_dir)
        except FileNotFoundError:
            return "done", None
        except ConnectorError:
            return "failed", "unsafe_target_path"
        try:
            try:
                st = os.lstat(name, dir_fd=dir_fd)
            except FileNotFoundError:
                return "done", None
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                return "failed", "unsafe_target_path"
            try:
                os.unlink(name, dir_fd=dir_fd)
            except FileNotFoundError:
                return "done", None
            except OSError:
                return "failed", "file_delete_failed"
            return "done", None
        finally:
            os.close(dir_fd)

    # -- stage 4: fenced SQLite completion/failure commit ---------------------------------------------------

    def _commit_task_result(self, task_id: str, lease_token: str, lease_epoch: int,
                            next_status: str, error_code: str | None) -> bool:
        now_wall = self._clock()
        stamp = now()
        with self.store.transaction() as conn:
            row = conn.execute(
                "SELECT connector_instance_id, task_kind FROM connector_retirement_tasks WHERE task_id = ?",
                (task_id,)).fetchone()
            if row is None:
                return False
            inst = conn.execute("SELECT principal_id, connector_id FROM connector_instances WHERE id = ?",
                                (row["connector_instance_id"],)).fetchone()
            cur = conn.execute(
                """
                UPDATE connector_retirement_tasks
                   SET status = ?,
                       last_error_code = ?,
                       lease_token = NULL,
                       leased_until = NULL,
                       updated_at = ?
                 WHERE task_id = ?
                   AND status = 'in_progress'
                   AND lease_token = ?
                   AND lease_epoch = ?
                   AND leased_until > ?
                """,
                (next_status, error_code, stamp, task_id, lease_token, lease_epoch, now_wall),
            )
            if cur.rowcount != 1:
                return False
            self.audit.write(
                conn,
                "connector.retire_task_done" if next_status == "done" else "connector.retire_task_failed",
                principal_id=inst["principal_id"] if inst else None,
                connector_id=inst["connector_id"] if inst else None,
                connector_instance=row["connector_instance_id"],
                retirement_task=task_id,
                action=row["task_kind"],
                status=next_status,
                reason=error_code,
            )
            return True

    # -- unified full-span locked execution -----------------------------------------------------------------

    async def execute_task(self, task_id: str, *, hooks: ReconcileHooks | None = None) -> dict[str, Any]:
        """Run one retirement task holding ``_task_locks[task_id]`` across all four stages.
        Worker-thread calls are shielded so cancellation never releases the lock while a
        thread is still executing SQLite or filesystem I/O (C0-R03)."""
        active_hooks = hooks if hooks is not None else self.hooks
        async with self.task_lock(task_id):
            claimed = await _shielded_to_thread(self._claim_task, task_id)
            if claimed is None:
                return {"task_id": task_id, "outcome": "not_claimable", "committed": False}
            task, lease_token, lease_epoch, _ = claimed

            if active_hooks and active_hooks.after_claim is not None:
                await active_hooks.after_claim(task_id, lease_epoch, lease_token)

            valid, fail_reason = await _shielded_to_thread(
                self._validate_before_io, task_id, lease_token, lease_epoch)
            if not valid:
                return {"task_id": task_id, "outcome": f"aborted_pre_io:{fail_reason}",
                        "lease_epoch": lease_epoch, "committed": False}

            if active_hooks and active_hooks.before_io is not None:
                await active_hooks.before_io(task_id, lease_epoch, lease_token)

            if task["task_kind"] == "upstream_rfc7009_revoke":
                next_status, error_code = await self._exec_upstream_revoke(task)
            elif task["task_kind"] == "delete_secret_file":
                next_status, error_code = await _shielded_to_thread(self._exec_delete_secret_file, task)
            else:
                next_status, error_code = "failed", "unknown_task_kind"

            if active_hooks and active_hooks.before_commit is not None:
                await active_hooks.before_commit(task_id, lease_epoch, lease_token, next_status)

            committed = await _shielded_to_thread(
                self._commit_task_result, task_id, lease_token, lease_epoch, next_status, error_code)
            return {
                "task_id": task_id,
                "task_kind": task["task_kind"],
                "lease_epoch": lease_epoch,
                "outcome": next_status if committed else "fenced_stale_commit",
                "error_code": error_code,
                "committed": committed,
            }

    def _claimable_task_ids(self, instance_id: str) -> list[str]:
        now_wall = self._clock()
        rows = self.store.query(
            """
            SELECT task_id
              FROM connector_retirement_tasks
             WHERE connector_instance_id = ?
               AND (depends_on_task_id IS NULL OR EXISTS (
                    SELECT 1 FROM connector_retirement_tasks p
                     WHERE p.task_id = connector_retirement_tasks.depends_on_task_id
                       AND p.status IN ('done', 'acknowledged')))
               AND (
                   status = 'pending'
                   OR (status = 'failed'
                       AND COALESCE(last_error_code, '') NOT IN ('token_file_missing', 'ol01_not_sent')
                       AND attempts < ?)
                   OR (status = 'in_progress' AND leased_until <= ?)
               )
             ORDER BY CASE WHEN depends_on_task_id IS NULL THEN 0 ELSE 1 END, created_at, task_id
            """,
            (instance_id, self.max_attempts, now_wall),
        )
        return [r["task_id"] for r in rows]

    def maybe_finalize_instance(self, instance_id: str) -> str:
        """Advance a retiring instance to terminal ``retired`` once every cleanup task is
        terminal and (for ``retiring_pending_file_removal``) the dedicated principal is
        confirmed disabled in SQLite (or migrated to registry mode)."""
        stamp = now()
        with self.store.transaction() as conn:
            inst = conn.execute("SELECT * FROM connector_instances WHERE id = ?", (instance_id,)).fetchone()
            if inst is None:
                raise ConnectorNotFoundError(f"unknown connector instance: {instance_id}")
            state = inst["state"]
            if state == "retired" or state not in RETIRING_INSTANCE_STATES:
                return state

            remaining = conn.execute(
                "SELECT COUNT(*) FROM connector_retirement_tasks "
                "WHERE connector_instance_id = ? AND status NOT IN ('done', 'acknowledged')",
                (instance_id,),
            ).fetchone()[0]
            if remaining > 0:
                return state

            if state == "retiring_pending_file_removal":
                mode = conn.execute("SELECT mode FROM config_state WHERE id = 1").fetchone()["mode"]
                principal = conn.execute("SELECT enabled, token_sha256 FROM principals WHERE id = ?",
                                         (inst["principal_id"],)).fetchone()
                if principal is not None and principal["enabled"]:
                    if mode == "registry":
                        # Operator migrated from file mode to registry mode; finish disabling the principal.
                        conn.execute(
                            "UPDATE principals SET enabled = 0, token_sha256 = NULL WHERE id = ?",
                            (inst["principal_id"],),
                        )
                        conn.execute("UPDATE policy_state SET revision = revision + 1 WHERE id = 1")
                    else:
                        # Still file mode and JSON config file still enables this principal.
                        return state

            conn.execute(
                "UPDATE connector_instances "
                "SET state = 'retired', retired_at = COALESCE(retired_at, ?), updated_at = ? "
                "WHERE id = ?",
                (stamp, stamp, instance_id),
            )
            self.audit.write(
                conn,
                "connector.retired",
                principal_id=inst["principal_id"],
                connector_id=inst["connector_id"],
                connector_version=inst["installed_version"],
                connector_instance=instance_id,
                ownership=inst["principal_ownership"],
                provider_account=inst["provider_account_id"],
                reason=inst["retired_reason"],
            )
            return "retired"

    async def reconcile_instance(self, instance_id: str, *, hooks: ReconcileHooks | None = None) -> dict[str, Any]:
        """Run claimable retirement tasks for ``instance_id`` in dependency order and
        attempt finalization to ``retired``."""
        results: list[dict[str, Any]] = []
        # Up to 3 passes so upstream_rfc7009_revoke completion unblocks delete_secret_file.
        for _ in range(3):
            task_ids = await asyncio.to_thread(self._claimable_task_ids, instance_id)
            if not task_ids:
                break
            progressed = False
            for tid in task_ids:
                res = await self.execute_task(tid, hooks=hooks)
                results.append(res)
                if res.get("committed") and res.get("outcome") in TERMINAL_TASK_STATES:
                    progressed = True
            if not progressed:
                break

        state = await asyncio.to_thread(self.maybe_finalize_instance, instance_id)
        remaining = await asyncio.to_thread(
            lambda: self.store.query_one(
                "SELECT COUNT(*) AS n FROM connector_retirement_tasks "
                "WHERE connector_instance_id = ? AND status NOT IN ('done', 'acknowledged')",
                (instance_id,),
            )["n"]
        )
        return {
            "instance_id": instance_id,
            "state": state,
            "finalized": state == "retired",
            "tasks_run": results,
            "tasks_remaining": int(remaining),
        }

    async def reconcile_all(self, *, hooks: ReconcileHooks | None = None) -> list[dict[str, Any]]:
        """Reconcile every retiring connector instance (startup & reload runner)."""
        rows = await asyncio.to_thread(
            self.store.query,
            "SELECT id FROM connector_instances WHERE state IN ('retiring', 'retiring_pending_file_removal') "
            "ORDER BY created_at, id",
        )
        reports: list[dict[str, Any]] = []
        for row in rows:
            reports.append(await self.reconcile_instance(row["id"], hooks=hooks))
        return reports

    async def acknowledge_task(self, task_id: str, *, reason: str, by: str | None = None,
                               authorize=None) -> dict[str, Any]:
        """Record explicit audited operator acknowledgment for a failed cleanup task
        (e.g., ``token_file_missing`` or persistently unreachable upstream RFC 7009),
        unblocking dependent file cleanup and instance finalization."""
        reason = _check_reason(reason)
        async with self.task_lock(task_id):
            def _ack() -> str:
                stamp = now()
                with self.store.transaction() as conn:
                    row = conn.execute("SELECT * FROM connector_retirement_tasks WHERE task_id = ?",
                                       (task_id,)).fetchone()
                    if row is None:
                        raise ConnectorNotFoundError(f"unknown retirement task: {task_id}")
                    if row["status"] != "failed":
                        raise ConnectorConflictError(
                            f"only failed retirement tasks may be acknowledged (current status: {row['status']})")
                    if authorize is not None:
                        authorize(conn)
                    inst = conn.execute("SELECT principal_id, connector_id FROM connector_instances WHERE id = ?",
                                        (row["connector_instance_id"],)).fetchone()
                    conn.execute(
                        "UPDATE connector_retirement_tasks "
                        "SET status = 'acknowledged', last_error_code = ?, lease_token = NULL, "
                        "    leased_until = NULL, updated_at = ? "
                        "WHERE task_id = ? AND status = 'failed'",
                        (reason, stamp, task_id),
                    )
                    self.audit.write(
                        conn,
                        "connector.retire_task_acknowledged",
                        principal_id=inst["principal_id"] if inst else None,
                        connector_id=inst["connector_id"] if inst else None,
                        connector_instance=row["connector_instance_id"],
                        retirement_task=task_id,
                        action=row["task_kind"],
                        reason=reason,
                        admin_id=by,
                    )
                    return row["connector_instance_id"]

            instance_id = await asyncio.to_thread(_ack)
        return await self.reconcile_instance(instance_id)


async def reconcile_offline(database: str | os.PathLike, *,
                            lease_seconds: float = DEFAULT_LEASE_SECONDS,
                            safety_margin: float = DEFAULT_SAFETY_MARGIN,
                            max_attempts: int = DEFAULT_MAX_ATTEMPTS,
                            clock: Callable[[], float] = time.time,
                            hooks: ReconcileHooks | None = None) -> list[dict[str, Any]]:
    """Run retirement reconciliation offline under the exclusive ``InstanceLock``.

    Refuses immediately with ``StoreError`` if a serving gateway (or another offline
    administration process) holds ``<database>.lock``.
    """
    lock = InstanceLock(database)
    lock.acquire()
    try:
        store = Store(database)
        try:
            registry = Registry(store)
            delegations = Delegations(store, registry.audit)
            credentials = PrincipalCredentials(store, registry.audit)
            reconciler = RetirementReconciler(
                store, registry, delegations, credentials,
                lease_seconds=lease_seconds, safety_margin=safety_margin,
                max_attempts=max_attempts, clock=clock, hooks=hooks,
            )
            return await reconciler.reconcile_all()
        finally:
            store.close()
    finally:
        lock.release()


# -- Connector lifecycle manager ----------------------------------------------------------------------------

class Connectors:
    """Connector instance registry, legacy grant attribution, and two-phase retirement."""

    def __init__(self, store: Store, registry: Registry, reconciler: RetirementReconciler, *,
                 on_evict_pending: Callable[[str], None] | None = None,
                 request_sweep: Callable[[], None] | None = None,
                 run_job: Callable[[Awaitable[Any]], Awaitable[Any]] | None = None):
        self.store = store
        self.registry = registry
        self.audit = registry.audit
        self.reconciler = reconciler
        self._on_evict_pending = on_evict_pending
        self._request_sweep = request_sweep
        self._run_job = run_job

    # -- queries --------------------------------------------------------------------------------------------

    def get_instance(self, instance_id: str) -> dict[str, Any]:
        row = self.store.query_one("SELECT * FROM connector_instances WHERE id = ?", (instance_id,))
        if row is None:
            raise ConnectorNotFoundError(f"unknown connector instance: {instance_id}")
        return _instance_dict(row)

    def list_instances(self, *, include_retired: bool = True) -> list[dict[str, Any]]:
        sql = "SELECT * FROM connector_instances"
        if not include_retired:
            sql += " WHERE state != 'retired'"
        sql += " ORDER BY created_at, id"
        return [_instance_dict(r) for r in self.store.query(sql)]

    def tasks_for_instance(self, instance_id: str) -> list[dict[str, Any]]:
        return [
            _task_dict(r)
            for r in self.store.query(
                "SELECT * FROM connector_retirement_tasks WHERE connector_instance_id = ? "
                "ORDER BY created_at, task_id",
                (instance_id,),
            )
        ]

    # -- staging & grant binding ----------------------------------------------------------------------------

    def stage_instance(self, connector_id: str, version: str, principal_id: str, *,
                       ownership: str = "dedicated", auth_mode: str = "oauth2_pkce",
                       provider_account_id: str | None = None,
                       client_registration_id: str | None = None,
                       state: str = "staged", by: str | None = None,
                       authorize=None) -> dict[str, Any]:
        """Stage a connector instance anchored on an existing principal.

        Enforces one active (non-retired) connector instance per principal via the
        unconditional partial unique index ``connector_instances_active_principal``.
        """
        if not isinstance(connector_id, str) or not _CONNECTOR_ID.fullmatch(connector_id):
            raise ConnectorError("invalid connector_id")
        if not isinstance(version, str) or not _SEMVER.fullmatch(version):
            raise ConnectorError("invalid connector version (SemVer required)")
        if not isinstance(principal_id, str) or not PRINCIPAL_ID.fullmatch(principal_id):
            raise ConnectorError("invalid principal_id")
        if ownership not in OWNERSHIPS:
            raise ConnectorError("ownership must be 'dedicated' or 'shared_legacy'")
        if auth_mode not in INSTANCE_AUTH_MODES:
            raise ConnectorError("auth_mode must be 'oauth2_pkce' or 'static_bearer'")
        if state not in ACTIVE_INSTANCE_STATES:
            raise ConnectorError(f"initial state must be one of {sorted(ACTIVE_INSTANCE_STATES)}")

        instance_id = _new_id("conn")
        stamp = now()
        try:
            with self.store.transaction() as conn:
                if conn.execute("SELECT 1 FROM principals WHERE id = ?", (principal_id,)).fetchone() is None:
                    raise ConnectorNotFoundError(f"unknown principal: {principal_id}")
                if authorize is not None:
                    authorize(conn)
                conn.execute(
                    """
                    INSERT INTO connector_instances (
                        id, connector_id, installed_version, principal_id, principal_ownership,
                        provider_account_id, client_registration_id, oauth_grant_id, auth_mode,
                        state, created_at, updated_at, retired_at, retired_reason
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, NULL, NULL)
                    """,
                    (instance_id, connector_id, version, principal_id, ownership,
                     provider_account_id, client_registration_id, auth_mode, state, stamp, stamp),
                )
                self.audit.write(
                    conn,
                    "connector.staged",
                    principal_id=principal_id,
                    connector_id=connector_id,
                    connector_version=version,
                    connector_instance=instance_id,
                    ownership=ownership,
                    provider_account=provider_account_id,
                    mode=auth_mode,
                    state=state,
                    admin_id=by,
                )
        except sqlite3.IntegrityError as exc:
            msg = str(exc).lower()
            if "connector_instances" in msg and ("unique" in msg or "principal_id" in msg):
                raise ConnectorConflictError(
                    f"principal {principal_id!r} already has an active connector instance") from exc
            raise ConnectorConflictError(str(exc)) from exc
        return self.get_instance(instance_id)

    def bind_grant(self, instance_id: str, oauth_grant_id: str, *, source: str = "enrollment",
                   by: str | None = None, authorize=None) -> dict[str, Any]:
        """Conclusively bind an OAuth grant to ``instance_id`` in ``connector_instance_grants``."""
        if source not in ("enrollment", "admin_plan"):
            raise ConnectorError("attribution_source must be 'enrollment' or 'admin_plan'")
        stamp = now()
        try:
            with self.store.transaction() as conn:
                inst = conn.execute("SELECT * FROM connector_instances WHERE id = ?", (instance_id,)).fetchone()
                if inst is None:
                    raise ConnectorNotFoundError(f"unknown connector instance: {instance_id}")
                if inst["state"] in RETIRING_INSTANCE_STATES or inst["state"] == "retired":
                    raise ConnectorConflictError("cannot bind a grant to a retiring or retired connector")
                grant = conn.execute("SELECT * FROM oauth_grants WHERE id = ?", (oauth_grant_id,)).fetchone()
                if grant is None:
                    raise ConnectorNotFoundError(f"unknown oauth grant: {oauth_grant_id}")
                if grant["principal_id"] != inst["principal_id"]:
                    raise ConnectorConflictError("oauth grant belongs to a different principal")
                if authorize is not None:
                    authorize(conn)
                existing = conn.execute(
                    "SELECT connector_instance_id FROM connector_instance_grants WHERE oauth_grant_id = ?",
                    (oauth_grant_id,),
                ).fetchone()
                if existing is not None:
                    if existing["connector_instance_id"] != instance_id:
                        raise ConnectorConflictError("oauth grant is already bound to another connector instance")
                else:
                    conn.execute(
                        "INSERT INTO connector_instance_grants "
                        "(connector_instance_id, oauth_grant_id, attribution_source, created_by, created_at) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (instance_id, oauth_grant_id, source, by, stamp),
                    )
                next_state = "active" if inst["state"] in ("staged", "pending_consent") else inst["state"]
                conn.execute(
                    "UPDATE connector_instances SET oauth_grant_id = ?, state = ?, updated_at = ? WHERE id = ?",
                    (oauth_grant_id, next_state, stamp, instance_id),
                )
                self.audit.write(
                    conn,
                    "connector.grant_bound",
                    principal_id=inst["principal_id"],
                    connector_id=inst["connector_id"],
                    connector_instance=instance_id,
                    oauth_grant=oauth_grant_id,
                    source=source,
                    admin_id=by,
                )
        except sqlite3.IntegrityError as exc:
            raise ConnectorConflictError(str(exc)) from exc
        return self.get_instance(instance_id)

    # -- legacy grant attribution (CG-4b) -------------------------------------------------------------------

    def _inspect_principal_grants(self, conn: sqlite3.Connection, instance: sqlite3.Row) -> tuple[list[dict], list[dict]]:
        """Classify active ``oauth_grants`` on ``instance['principal_id']`` into
        conclusively ``bound`` (in ``connector_instance_grants`` for this instance) vs.
        ``unattributed`` (everything else). Never matches by untrusted ``client_name``."""
        rows = conn.execute(
            """
            SELECT g.*, c.metadata AS client_metadata, cig.connector_instance_id AS bound_instance_id,
                   cig.attribution_source AS attribution_source
              FROM oauth_grants g
              LEFT JOIN oauth_clients c ON c.client_id = g.client_id
              LEFT JOIN connector_instance_grants cig ON cig.oauth_grant_id = g.id
             WHERE g.principal_id = ? AND g.state = 'active'
             ORDER BY g.created_at, g.id
            """,
            (instance["principal_id"],),
        ).fetchall()
        bound: list[dict[str, Any]] = []
        unattributed: list[dict[str, Any]] = []
        for row in rows:
            item = _grant_summary(row)
            if row["bound_instance_id"] == instance["id"]:
                item["attribution"] = "bound"
                item["attribution_source"] = row["attribution_source"]
                bound.append(item)
            else:
                item["attribution"] = "unattributed"
                item["bound_to_other_instance"] = row["bound_instance_id"]
                unattributed.append(item)
        return bound, unattributed

    def plan_legacy_attribution(self, instance_id: str, grant_ids: Iterable[str] = ()) -> dict[str, Any]:
        """Read-only dry run for attributing legacy OAuth grants to ``instance_id``.

        Inspects immutable ``(grant_id, oauth_client_id, redirect_uris, scopes, created_at,
        approved_by)`` metadata and NEVER guesses attribution from untrusted ``client_name``.
        """
        requested = list(dict.fromkeys(grant_ids))
        with self.store.snapshot() as conn:
            inst = conn.execute("SELECT * FROM connector_instances WHERE id = ?", (instance_id,)).fetchone()
            if inst is None:
                raise ConnectorNotFoundError(f"unknown connector instance: {instance_id}")
            already_bound, currently_unattributed = self._inspect_principal_grants(conn, inst)
            by_id = {g["grant_id"]: g for g in already_bound + currently_unattributed}
            planned_new: list[dict[str, Any]] = []
            for gid in requested:
                if gid not in by_id:
                    raise ConnectorNotFoundError(
                        f"active oauth grant {gid!r} not found on principal {inst['principal_id']!r}")
                entry = by_id[gid]
                if entry.get("bound_to_other_instance"):
                    raise ConnectorConflictError(
                        f"oauth grant {gid!r} is already bound to another connector instance")
                if entry["attribution"] != "bound":
                    planned_new.append({**entry, "attribution": "bound", "attribution_source": "admin_plan"})
            planned_ids = {g["grant_id"] for g in already_bound} | {g["grant_id"] for g in planned_new}
            remaining_unattributed = [g for g in currently_unattributed if g["grant_id"] not in planned_ids]
            return {
                "instance_id": instance_id,
                "principal_id": inst["principal_id"],
                "principal_ownership": inst["principal_ownership"],
                "bound_grants": already_bound + planned_new,
                "newly_bound_grant_ids": [g["grant_id"] for g in planned_new],
                "unattributed_grants": remaining_unattributed,
            }

    def apply_legacy_attribution(self, instance_id: str, grant_ids: Iterable[str], *,
                                 by: str | None = None, authorize=None) -> dict[str, Any]:
        """Atomically record explicitly operator-confirmed legacy grant attributions."""
        requested = list(dict.fromkeys(grant_ids))
        stamp = now()
        with self.store.transaction() as conn:
            inst = conn.execute("SELECT * FROM connector_instances WHERE id = ?", (instance_id,)).fetchone()
            if inst is None:
                raise ConnectorNotFoundError(f"unknown connector instance: {instance_id}")
            if inst["state"] in RETIRING_INSTANCE_STATES or inst["state"] == "retired":
                raise ConnectorConflictError("cannot attribute grants to a retiring or retired connector")
            if authorize is not None:
                authorize(conn)
            added: list[str] = []
            for gid in requested:
                grant = conn.execute(
                    "SELECT id, principal_id, state FROM oauth_grants WHERE id = ?", (gid,)).fetchone()
                if grant is None or grant["principal_id"] != inst["principal_id"] or grant["state"] != "active":
                    raise ConnectorNotFoundError(
                        f"active oauth grant {gid!r} not found on principal {inst['principal_id']!r}")
                existing = conn.execute(
                    "SELECT connector_instance_id FROM connector_instance_grants WHERE oauth_grant_id = ?",
                    (gid,),
                ).fetchone()
                if existing is not None:
                    if existing["connector_instance_id"] != instance_id:
                        raise ConnectorConflictError(
                            f"oauth grant {gid!r} is already bound to another connector instance")
                    continue
                conn.execute(
                    "INSERT INTO connector_instance_grants "
                    "(connector_instance_id, oauth_grant_id, attribution_source, created_by, created_at) "
                    "VALUES (?, ?, 'admin_plan', ?, ?)",
                    (instance_id, gid, by, stamp),
                )
                added.append(gid)
            if added:
                conn.execute(
                    "UPDATE connector_instances SET oauth_grant_id = COALESCE(oauth_grant_id, ?), "
                    "updated_at = ? WHERE id = ?",
                    (added[0], stamp, instance_id),
                )
                self.audit.write(
                    conn,
                    "connector.legacy_attributed",
                    principal_id=inst["principal_id"],
                    connector_id=inst["connector_id"],
                    connector_instance=instance_id,
                    ownership=inst["principal_ownership"],
                    count=len(added),
                    admin_id=by,
                )
        return self.plan_legacy_attribution(instance_id)

    # -- retirement preview (read-only) ---------------------------------------------------------------------

    def _provider_account_eligible(self, conn: sqlite3.Connection, inst: sqlite3.Row) -> bool:
        acct_id = inst["provider_account_id"]
        if not acct_id:
            return False
        acct = conn.execute("SELECT state FROM provider_accounts WHERE id = ?", (acct_id,)).fetchone()
        if acct is None or acct["state"] != "active":
            return False
        # Zero other active identity_associations (excluding this principal's own) and zero other
        # non-retired connector_instances referencing this provider_account.
        other_assoc = conn.execute(
            "SELECT 1 FROM identity_associations "
            "WHERE provider_account_id = ? AND state = 'active' AND principal_id != ? LIMIT 1",
            (acct_id, inst["principal_id"]),
        ).fetchone()
        if other_assoc is not None:
            return False
        other_conn = conn.execute(
            "SELECT 1 FROM connector_instances "
            "WHERE provider_account_id = ? AND id != ? AND state != 'retired' LIMIT 1",
            (acct_id, inst["id"]),
        ).fetchone()
        return other_conn is None

    def retire_preview(self, instance_id: str, *, retire_provider_account: bool = False) -> dict[str, Any]:
        """Strictly read-only retirement dry run matching actual Phase 1 + Phase 2 mutations."""
        with self.store.snapshot() as conn:
            inst = conn.execute("SELECT * FROM connector_instances WHERE id = ?", (instance_id,)).fetchone()
            if inst is None:
                raise ConnectorNotFoundError(f"unknown connector instance: {instance_id}")
            mode = conn.execute("SELECT mode FROM config_state WHERE id = 1").fetchone()["mode"]
            principal = conn.execute("SELECT id, enabled, token_sha256 FROM principals WHERE id = ?",
                                     (inst["principal_id"],)).fetchone()
            bound_grants, unattributed_grants = self._inspect_principal_grants(conn, inst)
            ownership = inst["principal_ownership"]

            is_shared_legacy = ownership == "shared_legacy"
            unexpected_unattributed_on_dedicated = (ownership == "dedicated" and len(unattributed_grants) > 0)

            if is_shared_legacy:
                static_action = (
                    "shared_static_token_preserved"
                    if principal and principal["token_sha256"] is not None
                    else "none"
                )
                return {
                    "instance_id": instance_id,
                    "connector_id": inst["connector_id"],
                    "principal_id": inst["principal_id"],
                    "state": inst["state"],
                    "configuration_mode": mode,
                    "principal_ownership": ownership,
                    "scoped_teardown_only": True,
                    "blocked_by_unexpected_unattributed_grants": False,
                    "bound_grants": bound_grants,
                    "unattributed_grants": unattributed_grants,
                    "static_token_action": static_action,
                    "principal_action": "preserved",
                    "unused_oauth_codes_to_purge": 0,
                    "delegations_to_revoke": [],
                    "principal_credentials_to_revoke": [],
                    "vault_actions": {"suspend_identity": False, "delete_grants": 0,
                                      "deny_pending_held": 0, "expire_approved_held": 0},
                    "identity_associations_to_revoke": [],
                    "provider_account_eligible": False,
                    "will_retire_provider_account": False,
                    "planned_tasks": [],
                    "file_mode_action_required": False,
                }

            unused_codes = conn.execute(
                "SELECT COUNT(*) FROM oauth_codes WHERE principal_id = ? AND grant_id IS NULL",
                (inst["principal_id"],),
            ).fetchone()[0]
            delegations = [
                {"id": r["id"], "upstream_id": r["upstream_id"], "upstream_revision": r["upstream_revision"],
                 "token_file": r["token_file"]}
                for r in conn.execute(
                    "SELECT id, upstream_id, upstream_revision, token_file FROM delegations "
                    "WHERE principal_id = ? AND state = 'active' ORDER BY id",
                    (inst["principal_id"],),
                ).fetchall()
            ]
            credentials = [
                {"id": r["id"], "upstream_id": r["upstream_id"], "upstream_revision": r["upstream_revision"],
                 "source": "vault" if r["secret_ref"] is not None else "file",
                 "secret_file": r["secret_file"]}
                for r in conn.execute(
                    "SELECT id, upstream_id, upstream_revision, secret_file, secret_ref FROM principal_credentials "
                    "WHERE principal_id = ? AND state = 'active' ORDER BY id",
                    (inst["principal_id"],),
                ).fetchall()
            ]
            vault_id = conn.execute(
                "SELECT suspended FROM vault_identities WHERE principal_id = ?",
                (inst["principal_id"],),
            ).fetchone()
            vault_grants = conn.execute(
                "SELECT COUNT(*) FROM vault_grants WHERE principal_id = ?",
                (inst["principal_id"],),
            ).fetchone()[0]
            vault_pending = conn.execute(
                "SELECT COUNT(*) FROM vault_held WHERE principal_id = ? AND state = 'pending'",
                (inst["principal_id"],),
            ).fetchone()[0]
            vault_approved = conn.execute(
                "SELECT COUNT(*) FROM vault_held WHERE principal_id = ? AND state = 'approved'",
                (inst["principal_id"],),
            ).fetchone()[0]
            assocs = [
                r["id"]
                for r in conn.execute(
                    "SELECT id FROM identity_associations WHERE principal_id = ? AND state != 'revoked' ORDER BY id",
                    (inst["principal_id"],),
                ).fetchall()
            ]
            acct_eligible = self._provider_account_eligible(conn, inst)

            planned_tasks: list[dict[str, Any]] = []
            for cred in credentials:
                if cred["source"] == "file":
                    planned_tasks.append({
                        "task_kind": "delete_secret_file",
                        "target_ref": str(self.reconciler.credentials.files.directory / cred["id"]),
                        "depends_on": None,
                    })
            for deleg in delegations:
                planned_tasks.append({
                    "task_kind": "upstream_rfc7009_revoke",
                    "target_ref": deleg["id"],
                    "depends_on": None,
                })
                planned_tasks.append({
                    "task_kind": "delete_secret_file",
                    "target_ref": str(self.reconciler.delegations.files.directory / f"{deleg['id']}.json"),
                    "depends_on": f"upstream_rfc7009_revoke:{deleg['id']}",
                })

            if mode == "file":
                file_needed = bool(principal and principal["enabled"])
                static_action = "file_owned_pending_removal" if (principal and principal["token_sha256"]) else "none"
                principal_action = "file_owned_pending_removal" if file_needed else "already_disabled"
            else:
                file_needed = False
                static_action = "clear" if (principal and principal["token_sha256"]) else "none"
                principal_action = "disable_and_clear_token"

            return {
                "instance_id": instance_id,
                "connector_id": inst["connector_id"],
                "principal_id": inst["principal_id"],
                "state": inst["state"],
                "configuration_mode": mode,
                "principal_ownership": ownership,
                "scoped_teardown_only": False,
                "blocked_by_unexpected_unattributed_grants": unexpected_unattributed_on_dedicated,
                "bound_grants": bound_grants,
                "unattributed_grants": unattributed_grants,
                "static_token_action": static_action,
                "principal_action": principal_action,
                "unused_oauth_codes_to_purge": int(unused_codes),
                "delegations_to_revoke": delegations,
                "principal_credentials_to_revoke": credentials,
                "vault_actions": {
                    "suspend_identity": vault_id is not None and not vault_id["suspended"],
                    "delete_grants": int(vault_grants),
                    "deny_pending_held": int(vault_pending),
                    "expire_approved_held": int(vault_approved),
                },
                "identity_associations_to_revoke": assocs,
                "provider_account_eligible": acct_eligible,
                "will_retire_provider_account": bool(retire_provider_account and acct_eligible),
                "planned_tasks": planned_tasks,
                "file_mode_action_required": file_needed,
            }

    # -- Phase 1 atomic cutover + Phase 2 fenced reconciliation ---------------------------------------------

    def retire_phase1(self, instance_id: str, *, reason: str = "operator_revoked",
                      by: str | None = None, retire_provider_account: bool = False,
                      authorize=None) -> dict[str, Any]:
        """Phase 1 atomic SQLite ``BEGIN IMMEDIATE`` authority cutover (ZERO disk or network I/O).

        Idempotent if the instance is already ``retiring``, ``retiring_pending_file_removal``,
        or ``retired``.
        """
        reason = _check_reason(reason)
        stamp = now()
        with self.store.transaction() as conn:
            inst = conn.execute("SELECT * FROM connector_instances WHERE id = ?", (instance_id,)).fetchone()
            if inst is None:
                raise ConnectorNotFoundError(f"unknown connector instance: {instance_id}")
            principal_id = inst["principal_id"]
            ownership = inst["principal_ownership"]

            # Idempotency: already retiring or retired -> zero duplicate mutations.
            if inst["state"] in RETIRING_INSTANCE_STATES or inst["state"] == "retired":
                return {
                    "instance_id": instance_id,
                    "principal_id": principal_id,
                    "principal_ownership": ownership,
                    "state": inst["state"],
                    "already_retiring": True,
                    "scoped_teardown_only": ownership == "shared_legacy",
                    "revoked_grants": [],
                    "preserved_unattributed_grants": [],
                    "tasks_enqueued": 0,
                }

            if authorize is not None:
                authorize(conn)

            mode = conn.execute("SELECT mode FROM config_state WHERE id = 1").fetchone()["mode"]
            bound_grants, unattributed_grants = self._inspect_principal_grants(conn, inst)

            # Blast-radius guard for dedicated principals with unexpected unattributed active grants:
            # refuse rather than silently blocking unrelated OAuth grants under dedicated_connector_blocked.
            if ownership == "dedicated" and unattributed_grants:
                raise ConnectorConflictError(
                    "dedicated principal has unexpected unattributed active OAuth grants; "
                    "attribute or manually revoke them before retiring this connector")

            # Shared legacy principal: scoped teardown ONLY.
            if ownership == "shared_legacy":
                oauth_reason = "account_retired" if reason == "account_retired" else "administrator"
                revoked_grant_ids: list[str] = []
                for g in bound_grants:
                    gid = g["grant_id"]
                    conn.execute(
                        "UPDATE oauth_grants SET state = 'revoked', revoked_reason = ?, updated_at = ? "
                        "WHERE id = ? AND state = 'active'",
                        (oauth_reason, stamp, gid),
                    )
                    conn.execute(
                        "UPDATE oauth_tokens SET state = 'revoked' WHERE grant_id = ? AND state = 'active'",
                        (gid,),
                    )
                    revoked_grant_ids.append(gid)
                conn.execute(
                    "UPDATE connector_instances SET state = 'retiring', retired_at = ?, "
                    "retired_reason = ?, updated_at = ? WHERE id = ?",
                    (stamp, reason, stamp, instance_id),
                )
                principal = conn.execute("SELECT token_sha256 FROM principals WHERE id = ?",
                                         (principal_id,)).fetchone()
                static_preserved = bool(principal and principal["token_sha256"] is not None)
                self.audit.write(
                    conn,
                    "connector.retire_started",
                    principal_id=principal_id,
                    connector_id=inst["connector_id"],
                    connector_version=inst["installed_version"],
                    connector_instance=instance_id,
                    ownership=ownership,
                    config_mode=mode,
                    count=len(revoked_grant_ids),
                    reason="shared_static_token_preserved" if static_preserved else reason,
                    admin_id=by,
                )
                return {
                    "instance_id": instance_id,
                    "principal_id": principal_id,
                    "principal_ownership": ownership,
                    "state": "retiring",
                    "already_retiring": False,
                    "scoped_teardown_only": True,
                    "shared_static_token_preserved": static_preserved,
                    "revoked_grants": revoked_grant_ids,
                    "preserved_unattributed_grants": unattributed_grants,
                    "tasks_enqueued": 0,
                }

            # Dedicated principal full teardown (zero disk or network I/O in this transaction).
            principal = conn.execute("SELECT enabled, token_sha256 FROM principals WHERE id = ?",
                                     (principal_id,)).fetchone()
            target_state = (
                "retiring_pending_file_removal"
                if (mode == "file" and principal is not None and principal["enabled"])
                else "retiring"
            )
            conn.execute(
                "UPDATE connector_instances SET state = ?, retired_at = ?, retired_reason = ?, updated_at = ? "
                "WHERE id = ?",
                (target_state, stamp, reason, stamp, instance_id),
            )

            # 1. Incoming OAuth grants, tokens, and unused authorization codes.
            oauth_reason = "account_retired" if reason == "account_retired" else "administrator"
            active_grants = [
                r["id"]
                for r in conn.execute(
                    "SELECT id FROM oauth_grants WHERE principal_id = ? AND state = 'active'",
                    (principal_id,),
                ).fetchall()
            ]
            for gid in active_grants:
                conn.execute(
                    "UPDATE oauth_grants SET state = 'revoked', revoked_reason = ?, updated_at = ? "
                    "WHERE id = ? AND state = 'active'",
                    (oauth_reason, stamp, gid),
                )
                conn.execute(
                    "UPDATE oauth_tokens SET state = 'revoked' WHERE grant_id = ? AND state = 'active'",
                    (gid,),
                )
            conn.execute("DELETE FROM oauth_codes WHERE principal_id = ? AND grant_id IS NULL", (principal_id,))

            # 2. Principal mutation ONLY in registry mode (never mutate file-owned principals in file mode).
            if mode == "registry":
                conn.execute(
                    "UPDATE principals SET enabled = 0, token_sha256 = NULL WHERE id = ?",
                    (principal_id,),
                )

            # 3. Outgoing principal_credentials (file & vault bindings).
            cred_rows = conn.execute(
                "SELECT id, upstream_id, secret_file, secret_ref FROM principal_credentials "
                "WHERE principal_id = ? AND state = 'active' ORDER BY id",
                (principal_id,),
            ).fetchall()
            for crow in cred_rows:
                conn.execute(
                    "UPDATE principal_credentials SET state = 'revoked', reason = ?, updated_at = ? WHERE id = ?",
                    (reason, stamp, crow["id"]),
                )
                self.audit.write(
                    conn,
                    "credential.revoked",
                    principal_id=principal_id,
                    upstream_id=crow["upstream_id"],
                    credential=crow["id"],
                    source="vault" if crow["secret_ref"] is not None else "file",
                    reason=reason,
                    admin_id=by,
                )

            # 4. Outgoing ContextBridge delegations.
            del_rows = conn.execute(
                "SELECT id, upstream_id FROM delegations WHERE principal_id = ? AND state = 'active' ORDER BY id",
                (principal_id,),
            ).fetchall()
            for drow in del_rows:
                conn.execute(
                    "UPDATE delegations SET state = 'revoked', reason = ?, updated_at = ? WHERE id = ?",
                    (reason, stamp, drow["id"]),
                )
                self.audit.write(
                    conn,
                    "delegation.revoked",
                    principal_id=principal_id,
                    upstream_id=drow["upstream_id"],
                    delegation=drow["id"],
                    reason=reason,
                    admin_id=by,
                )

            # 5. Vault identity suspension, grant deletion, and held-approval closure (respects vault_held_final).
            conn.execute(
                "UPDATE vault_identities SET suspended = 1, updated_at = ? WHERE principal_id = ?",
                (stamp, principal_id),
            )
            conn.execute("DELETE FROM vault_grants WHERE principal_id = ?", (principal_id,))
            conn.execute(
                "UPDATE vault_held SET state = 'denied', updated_at = ? WHERE principal_id = ? AND state = 'pending'",
                (stamp, principal_id),
            )
            conn.execute(
                "UPDATE vault_held SET state = 'expired', updated_at = ? WHERE principal_id = ? AND state = 'approved'",
                (stamp, principal_id),
            )

            # 6. Identity associations & guarded optional provider_account retirement.
            assoc_reason = "account_retired" if reason == "account_retired" else "operator_revoked"
            conn.execute(
                "UPDATE identity_associations SET state = 'revoked', revoked_reason = ?, updated_at = ? "
                "WHERE principal_id = ? AND state != 'revoked'",
                (assoc_reason, stamp, principal_id),
            )
            acct_retired = False
            if retire_provider_account and self._provider_account_eligible(conn, inst):
                conn.execute(
                    "UPDATE provider_accounts SET state = 'retired', updated_at = ? WHERE id = ? AND state = 'active'",
                    (stamp, inst["provider_account_id"]),
                )
                acct_retired = True

            # 7. Bump policy_state.revision unconditionally so Evaluator cache invalidates and
            #    revocation sweep fires immediately in both registry and file modes.
            conn.execute("UPDATE policy_state SET revision = revision + 1 WHERE id = 1")

            # 8. Enqueue durable, non-secret post-commit cleanup tasks (INSERT OR IGNORE).
            tasks_enqueued = 0
            for crow in cred_rows:
                if crow["secret_ref"] is None:
                    target_path = str(self.reconciler.credentials.files.directory / crow["id"])
                    cur = conn.execute(
                        """
                        INSERT OR IGNORE INTO connector_retirement_tasks (
                            task_id, connector_instance_id, task_kind, target_ref, depends_on_task_id,
                            status, lease_epoch, lease_token, leased_until, attempts, last_error_code,
                            created_at, updated_at
                        ) VALUES (?, ?, 'delete_secret_file', ?, NULL, 'pending', 0, NULL, NULL, 0, NULL, ?, ?)
                        """,
                        (_new_id("rtask"), instance_id, target_path, stamp, stamp),
                    )
                    tasks_enqueued += cur.rowcount

            for drow in del_rows:
                revoke_tid = _new_id("rtask")
                cur_rev = conn.execute(
                    """
                    INSERT OR IGNORE INTO connector_retirement_tasks (
                        task_id, connector_instance_id, task_kind, target_ref, depends_on_task_id,
                        status, lease_epoch, lease_token, leased_until, attempts, last_error_code,
                        created_at, updated_at
                    ) VALUES (?, ?, 'upstream_rfc7009_revoke', ?, NULL, 'pending', 0, NULL, NULL, 0, NULL, ?, ?)
                    """,
                    (revoke_tid, instance_id, drow["id"], stamp, stamp),
                )
                if cur_rev.rowcount == 0:
                    existing_rev = conn.execute(
                        "SELECT task_id FROM connector_retirement_tasks "
                        "WHERE connector_instance_id = ? AND task_kind = 'upstream_rfc7009_revoke' AND target_ref = ?",
                        (instance_id, drow["id"]),
                    ).fetchone()
                    revoke_tid = existing_rev["task_id"]
                else:
                    tasks_enqueued += 1

                del_path = str(self.reconciler.delegations.files.directory / f"{drow['id']}.json")
                cur_del = conn.execute(
                    """
                    INSERT OR IGNORE INTO connector_retirement_tasks (
                        task_id, connector_instance_id, task_kind, target_ref, depends_on_task_id,
                        status, lease_epoch, lease_token, leased_until, attempts, last_error_code,
                        created_at, updated_at
                    ) VALUES (?, ?, 'delete_secret_file', ?, ?, 'pending', 0, NULL, NULL, 0, NULL, ?, ?)
                    """,
                    (_new_id("rtask"), instance_id, del_path, revoke_tid, stamp, stamp),
                )
                tasks_enqueued += cur_del.rowcount

            self.audit.write(
                conn,
                "connector.retire_started",
                principal_id=principal_id,
                connector_id=inst["connector_id"],
                connector_version=inst["installed_version"],
                connector_instance=instance_id,
                ownership=ownership,
                provider_account=inst["provider_account_id"],
                config_mode=mode,
                state=target_state,
                count=tasks_enqueued,
                reason=reason,
                admin_id=by,
            )

        return {
            "instance_id": instance_id,
            "principal_id": principal_id,
            "principal_ownership": ownership,
            "state": target_state,
            "already_retiring": False,
            "scoped_teardown_only": False,
            "revoked_grants": active_grants,
            "preserved_unattributed_grants": [],
            "provider_account_retired": acct_retired,
            "tasks_enqueued": tasks_enqueued,
        }

    async def retire(self, instance_id: str, *, reason: str = "operator_revoked",
                     by: str | None = None, retire_provider_account: bool = False,
                     authorize=None, run_reconcile: bool = True,
                     hooks: ReconcileHooks | None = None) -> dict[str, Any]:
        """Execute Phase 1 atomic cutover, evict pending OAuth consents, trigger A2A task
        revocation sweep, and run Phase 2 reconciliation through the shared reconciler."""
        async def _body() -> dict[str, Any]:
            phase1 = await _shielded_to_thread(
                self.retire_phase1, instance_id, reason=reason, by=by,
                retire_provider_account=retire_provider_account, authorize=authorize,
            )
            if not phase1["scoped_teardown_only"]:
                if self._on_evict_pending is not None:
                    self._on_evict_pending(phase1["principal_id"])
                if self._request_sweep is not None:
                    self._request_sweep()
            if run_reconcile:
                reconcile = await self.reconciler.reconcile_instance(instance_id, hooks=hooks)
            else:
                reconcile = None
            return {**phase1, "reconcile": reconcile, "state": reconcile["state"] if reconcile else phase1["state"]}

        if self._run_job is not None:
            return await self._run_job(_body())
        return await _body()
