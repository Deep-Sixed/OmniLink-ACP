"""Administrative review of grants the configuration sync will not make on its own (3a-3b).

A sync never re-approves (see ``config_sync``). Two kinds of grant wait for an
administrator instead:

- **suspended:** the upstream or capability changed after the grant was approved;
- **needs approval:** the file lists a capability the client held before, but
  under different authority (it was removed, the client disabled or the namespace
  replaced, and the capability changed in between).

``pending`` lists both, each with a review token. The token is a digest of
everything the approval would bind: the principal, the capability, and the full
authority of both the upstream-access and the capability grant (upstream ID and
revision, capability revision and activation), plus the grants it re-binds.
``approve`` takes that token back and recomputes it inside the approving
transaction, so a replaced upstream, a changed destination or a capability that
disappeared and came back identically between review and approval is refused.

Only entries the file grants can be approved: the file stays the source of truth,
and a sync would revoke anything else. ``reject`` records a refusal of a
suspended grant (it stays suspended). Every action is audited.

**Offline and exclusive.** Until the management API (3b), review runs with the
gateway stopped. Every command takes the instance lock (so it is refused while a
gateway serves the database), syncs the current file first, and checks
membership against exactly that applied file. So an approval can never be based
on a file older than the registry's, or race a sync. Discovery during that sync is
audited, as at gateway start-up.

    omnilink-admin --config gateway.json pending
    omnilink-admin --config gateway.json approve alice mcp:docs/search --review <token>
    omnilink-admin --config gateway.json reject <grant id>
"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import hashlib
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .auth import ConfigError
from .capabilities import CapabilityError, agent_id, parse_agent_id, parse_capability
from .cli import default_database
from .config_sync import SyncState, _latest, _may_grant, parse_config, sync_file
from .core.admins import ROLES, AdminError as AdminIdentityError, Admins
from .core.lock import InstanceLock
from .core.logins import LoginError, Logins, provisioning_uri
from .core.oauth import OAuthState, OAuthStateError
from .core.model import Binding, canonical_json
from .core.registry import Registry, RegistryError
from .core.store import Store, StoreError
from .a2a_backend import A2AAdapter, Adapters
from .mcp_backend import MCPAdapter
from .registry_mode import MigrationError, migrate, refresh


class AdminError(Exception):
    pass


@dataclass(frozen=True)
class Pending:
    principal: str
    capability: str
    state: str                     # "suspended" or "needs approval"
    revision: str                  # the capability revision under review
    upstream_revision: int
    grant_ids: tuple[int, ...]     # suspended grants this approval re-binds
    reason: str | None
    review: str                    # digest of the full authority being approved
    upstream_id: str | None = None   # with revision, upstream_revision and activation: the
    activation: int | None = None    # capability authority the approval binds to


def _second(capability: str) -> tuple[str, str, str]:
    """``(namespace, kind, target)`` of the grant an entry needs beside upstream access:
    the capability grant, or for an agent ID (4b) the agent-level grant."""
    agent = parse_agent_id(capability)
    if agent is not None:
        return agent, "agent", agent
    _, namespace, _ = parse_capability(capability)
    return namespace, "capability", capability


def _bindings(registry: Registry, capability: str) -> tuple[str, Binding, Binding]:
    namespace, kind, target = _second(capability)
    return namespace, registry.binding_for("upstream", namespace), registry.binding_for(kind, target)


def _review(principal: str, capability: str, state: str, up: Binding, cap: Binding, ids: tuple) -> str:
    material = canonical_json([principal, capability, state, list(up.authority()), list(cap.authority()), list(ids)])
    return hashlib.sha256(material.encode()).hexdigest()[:32]


def _entry(registry: Registry, principal: str, capability: str, suspended_only: bool = False) -> Pending | None:
    """The review entry for one (principal, capability), or None. With
    ``suspended_only`` (registry mode) an entry exists only when at least one of
    the two grants is suspended and the other is suspended or held: approval then
    re-binds existing suspended grants and never creates one, so a capability an
    administrator revoked is never brought back as a side effect of approving the
    upstream access beside it."""
    try:
        namespace, up_binding, cap_binding = _bindings(registry, capability)
    except (CapabilityError, RegistryError):
        return None                        # not in a catalogue: pending discovery, nothing to review
    states, ids, reasons = [], [], []
    _, second_kind, second_target = _second(capability)
    for kind, target, binding in (("upstream", namespace, up_binding), (second_kind, second_target, cap_binding)):
        state = _may_grant(registry, principal, kind, target, binding)
        states.append(state)
        if state == "suspended":
            row = _latest(registry, principal, kind, target)
            ids.append(row["id"])
            reasons.append(row["suspended_reason"])
    if suspended_only and ("suspended" not in states or not set(states) <= {"suspended", "held"}):
        return None
    for state in ("suspended", "needs approval"):
        if state in states:
            return Pending(principal, capability, state, cap_binding.capability_revision,
                           cap_binding.upstream_revision, tuple(ids), next((r for r in reasons if r), None),
                           _review(principal, capability, state, up_binding, cap_binding, tuple(ids)),
                           cap_binding.upstream_id, cap_binding.activation)
    return None


def pending(registry: Registry, config: dict) -> list[Pending]:
    _, clients = parse_config(config)
    found = []
    with registry.store.snapshot():
        for principal, record in sorted(clients.items()):
            if record.revoked:
                continue
            for capability in sorted(record.allow):
                entry = _entry(registry, principal, capability)
                if entry is not None:
                    found.append(entry)
    return found


def approve(registry: Registry, config: dict, principal: str, capability: str, review: str,
            stale: frozenset[str] = frozenset()) -> list[str]:
    """Approve one reviewed entry the file grants (file mode); returns what was done.
    The review token is recomputed inside the approving transaction. ``stale``
    names namespaces whose discovery failed in the sync just made: their catalogue
    is not fresh, so an approval against it is refused."""
    _, clients = parse_config(config)
    record = clients.get(principal)
    namespace = _namespace(capability)
    if namespace in stale:
        raise AdminError(f"discovery of {namespace} failed; its catalogue is not fresh, so it cannot be reviewed")
    if record is None or record.revoked or capability not in record.allow:
        raise AdminError("the configuration file does not grant this capability to this client")
    return approve_entry(registry, principal, capability, review, stale)


def _namespace(capability: str) -> str:
    try:
        return _second(capability)[0]
    except CapabilityError as exc:
        raise AdminError("not a capability or agent ID") from exc


def approve_entry(registry: Registry, principal: str, capability: str, review: str,
                  stale: frozenset[str] = frozenset(), check=None, suspended_only: bool = False) -> list[str]:
    """The approval itself, with no file (registry mode, or after ``approve``'s
    membership check). ``check(conn)``, if given, runs first in the same
    transaction (the management API re-authorizes its administrator and checks the
    catalogue's freshness there). ``suspended_only`` (registry mode): only
    suspended grants are re-bound, nothing is created (see ``_entry``)."""
    namespace = _namespace(capability)
    if namespace in stale:
        raise AdminError(f"discovery of {namespace} failed; its catalogue is not fresh, so it cannot be reviewed")
    done = []
    with registry.store.transaction() as conn:
        if check is not None:
            check(conn)
        entry = _entry(registry, principal, capability, suspended_only)
        if entry is None:
            raise AdminError("nothing to approve for this entry")
        if entry.review != review:
            raise AdminError("the authority changed since it was reviewed; run pending again")
        namespace, up_binding, cap_binding = _bindings(registry, capability)
        _, second_kind, second_target = _second(capability)
        for kind, target, binding in (("upstream", namespace, up_binding), (second_kind, second_target, cap_binding)):
            state = _may_grant(registry, principal, kind, target, binding)
            if state == "held":
                continue
            if state == "suspended":
                registry.approve(_latest(registry, principal, kind, target)["id"], expect=binding)
                done.append(f"approved suspended {kind} grant {target}")
            elif suspended_only:
                raise AdminError("nothing to approve for this entry")
            else:
                registry.grant("principal", principal, "allow", kind, target, expect=binding)
                done.append(f"granted {kind} {target}")
    return done


def pending_registry(registry: Registry) -> list[Pending]:
    """Registry mode: the suspended grants waiting for review (there is no file, so
    nothing else is waiting: new grants are made through the API, against the
    authority the administrator names)."""
    pairs = set()
    with registry.store.snapshot():
        for row in registry.store.query(
                "SELECT subject_id, target_kind, target FROM grants WHERE subject_kind = 'principal'"
                " AND effect = 'allow' AND state = 'suspended'"):
            if row["target_kind"] == "capability":
                pairs.add((row["subject_id"], row["target"]))
            elif row["target_kind"] == "agent":
                pairs.add((row["subject_id"], agent_id(row["target"])))
            elif row["target_kind"] == "upstream":
                for cap in registry.store.query(
                        "SELECT DISTINCT target_kind, target FROM grants WHERE subject_kind = 'principal'"
                        " AND subject_id = ? AND effect = 'allow' AND target_kind IN ('capability', 'agent')"
                        " AND state != 'revoked'", (row["subject_id"],)):
                    if cap["target_kind"] == "agent":
                        if cap["target"] == row["target"]:
                            pairs.add((row["subject_id"], agent_id(cap["target"])))
                    elif cap["target"].split(":", 1)[1].split("/", 1)[0] == row["target"]:
                        pairs.add((row["subject_id"], cap["target"]))
        return [entry for principal, capability in sorted(pairs)
                if (entry := _entry(registry, principal, capability, suspended_only=True)) is not None]


def reject(registry: Registry, grant_id: int) -> None:
    registry.reject(grant_id)


ADMIN_COMMANDS = {"create-admin", "rotate-admin", "enable-admin", "disable-admin", "revoke-admin",
                  "set-admin-expiry", "set-admin-role", "list-admins",
                  "set-admin-login", "clear-admin-login", "oauth-clients", "oauth-grants", "revoke-oauth-grant"}


def _discovery() -> Adapters:
    from .grpc_backend import GRPCAdapter
    from .rest_backend import RESTAdapter
    return Adapters({"mcp": MCPAdapter(), "a2a": A2AAdapter(), "rest": RESTAdapter(), "grpc": GRPCAdapter()})


def _when(text: str | None) -> datetime | None:
    if text is None or text == "none":
        return None
    value = datetime.fromisoformat(text)
    if value.tzinfo is None:
        raise ValueError("the expiry must include a timezone")
    return value


def _read_passphrase(args) -> str:
    """From standard input with ``--passphrase-stdin`` (one line), otherwise typed
    twice at the terminal without echo. Never from the command line."""
    if args.passphrase_stdin:
        return sys.stdin.readline().rstrip("\n")
    first = getpass.getpass("Passphrase: ")
    if getpass.getpass("Again: ") != first:
        raise LoginError("the passphrases differ")
    return first


def _identities(database: Path, args) -> None:
    """Administrator commands. Offline: the instance lock is held, so they are refused
    while a gateway serves this database. ``create-admin`` is also the recovery
    procedure when no usable full administrator is left."""
    with InstanceLock(database):
        store = Store(database)
        try:
            admins = Admins(store, Registry(store).audit)
            command, admin_id = args.command, getattr(args, "admin_id", None)
            if command == "create-admin":
                token = admins.create(admin_id, args.role, _when(args.expires), by="offline")
                print(f"admin: {admin_id}\nrole: {args.role}\ntoken: {token}")
                print("Store this token now: it is shown only once and only its hash is kept.", file=sys.stderr)
            elif command == "rotate-admin":
                print(f"token: {admins.rotate(admin_id, by='offline')}")
                print("Store this token now: it is shown only once and only its hash is kept.", file=sys.stderr)
            elif command in ("enable-admin", "disable-admin"):
                admins.set_enabled(admin_id, command == "enable-admin", by="offline")
            elif command == "revoke-admin":
                admins.revoke(admin_id, by="offline")
            elif command == "set-admin-expiry":
                admins.set_expiry(admin_id, _when(args.expires), by="offline")
            elif command == "set-admin-role":
                admins.set_role(admin_id, args.role, by="offline")
            elif command == "set-admin-login":
                passphrase = _read_passphrase(args)
                secret = Logins(store, admins.audit).set(admin_id, passphrase, by="offline")
                print(f"admin: {admin_id}\ntotp_secret: {secret}\nprovisioning_uri: "
                      f"{provisioning_uri(secret, admin_id)}")
                print("Add this to an authenticator app now: the secret is shown only once.", file=sys.stderr)
            elif command == "clear-admin-login":
                Logins(store, admins.audit).clear(admin_id, by="offline")
            elif command == "oauth-clients":
                for c in OAuthState(store, admins.audit).clients():
                    print(f"{c['client_id']}\t{c['created_at']}\t{' '.join(c['redirect_uris'])}")
            elif command == "oauth-grants":
                for g in OAuthState(store, admins.audit).grants():
                    print(f"{g['id']}\t{g['state']}\tclient={g['client_id']}\tprincipal={g['principal_id']}"
                          f"\tscopes={' '.join(g['scopes'])}\tapproved_by={g['approved_by']}")
            elif command == "revoke-oauth-grant":
                if OAuthState(store, admins.audit).revoke_grant(args.grant_id, "administrator", by="offline"):
                    print(f"revoked OAuth grant {args.grant_id}")
                else:
                    print(f"OAuth grant {args.grant_id} was already revoked")
            else:
                for a in admins.list():
                    print(f"{a['id']}\t{a['role']}\t{'enabled' if a['enabled'] else 'disabled'}"
                          f"\t{'token' if a['has_token'] else 'no token'}\texpires={a['expires_at'] or 'never'}")
        finally:
            store.close()


async def _offline(config_path: Path | None, database: Path, action) -> None:
    """Run ``action(registry, applied_config, stale_namespaces)`` with the gateway's
    lock held. In file mode the current file is synced first, so the review sees
    exactly the configuration it acts on; in registry mode there is no file
    (``applied_config`` is None) and the catalogues are refreshed instead. Either way
    the action knows which catalogues could not be refreshed."""
    with InstanceLock(database):
        store = Store(database)
        try:
            registry = Registry(store)
            if store.configuration_mode == "registry":
                report = await refresh(registry, _discovery())
                action(registry, None, frozenset(n for n, _ in report.discovery_failed))
                return
            if config_path is None:
                raise AdminError("--config is required for a database in file mode")
            state = SyncState()
            await sync_file(registry, config_path, _discovery(), state)
            action(registry, state.config, frozenset(state.stale))
        finally:
            store.close()


def _delegation_request(registry: Registry, args) -> tuple[list[str], list[str]]:
    """The devices and scopes a delegation requests: given with ``--device`` and ``--scope``,
    or else from a mission profile's ContextBridge template (``--profile``, a profile
    assigned to the principal), or else the defaults (``local``, ``computer:read``). A
    template only fills in the request; ContextBridge's owner approves the delegation, or
    not, in ContextBridge's own consent, and nothing is ever copied from another principal."""
    from .core.profiles import ProfileError, Profiles, device_limit
    devices, scopes = args.device, args.scope
    if getattr(args, "profile", None):
        try:
            template = Profiles(registry).template(args.principal, args.namespace, args.profile)
        except ProfileError as exc:
            raise AdminError(str(exc)) from exc
        devices = devices or template["devices"] or None
        scopes = scopes or template["scopes"] or None
    devices, scopes = devices or ["local"], scopes or ["computer:read"]
    with registry.store.snapshot() as conn:
        limit = device_limit(conn, args.principal, args.namespace)
    outside = sorted(set(devices) - limit) if limit is not None else []
    if outside:
        print(f"warning: {args.principal}'s profiles or restrictions do not let it name {', '.join(outside)} on "
              f"{args.namespace}; calls naming them will be refused", file=sys.stderr)
    return devices, scopes


async def _delegation(database: Path, args) -> None:
    """ContextBridge delegations (4e), offline like every administrator command:
    ``delegate`` links a principal to a ContextBridge upstream through ContextBridge's
    own consent; ``delegations`` lists them; ``revoke-delegation`` ends one (and asks
    ContextBridge to revoke its token)."""
    from .contextbridge import Delegations, link
    if args.command == "delegate" and getattr(args, "via", None):
        return await _hosted_delegation(database, args)
    with InstanceLock(database):
        store = Store(database)
        try:
            registry = Registry(store)
            delegations = Delegations(store, registry.audit)
            if args.command == "delegations":
                for d in delegations.listing():
                    print(f"{d['id']}\t{d['state']}\tprincipal={d['principal']}\tupstream={d['upstream_id']}"
                          f"@{d['upstream_revision']}\tdevices={','.join(d['devices'])}"
                          + (f"\treason={d['reason']}" if d['reason'] else ""))
                return
            upstream = registry.active_upstream(args.namespace)
            if upstream is None:
                raise AdminError(f"no active upstream {args.namespace!r}")
            if not registry.principal_active(args.principal):
                raise AdminError(f"no active principal {args.principal!r}")
            if args.command == "delegate":
                def show(url: str) -> None:
                    print("Open this address as the ContextBridge owner and approve the request "
                          "(choose the scopes and devices this client may use):", file=sys.stderr)
                    print(url, flush=True)
                devices, scopes = _delegation_request(registry, args)
                delegation_id = await link(store, registry.audit, upstream, args.principal, devices, scopes,
                                           show=show, timeout=args.timeout)
                print(f"delegation {delegation_id} is active for {args.principal} on {args.namespace}")
                return
            current = delegations.active(args.principal, upstream.id)
            if current is None:
                print(f"{args.principal} has no active delegation on {args.namespace}")
                return
            # Revoked here first (never depending on reaching ContextBridge), then in
            # ContextBridge, and only at the upstream revision it was approved for (OL-01).
            _, upstream_outcome = await delegations.revoke_everywhere(current.id, "administrator", upstream)
            if upstream_outcome == "not_sent":
                print("warning: the upstream changed since this delegation was approved, so its token was not "
                      "sent to the upstream as it is now; revoke the client in ContextBridge itself "
                      "(contextbridge-admin oauth-revoke)", file=sys.stderr)
            elif upstream_outcome != "confirmed":
                print("warning: ContextBridge did not confirm revoking the token; revoke the client there too "
                      "(contextbridge-admin oauth-revoke)", file=sys.stderr)
            print(f"revoked delegation {current.id}")
        finally:
            store.close()


def _vault_access(database: Path, args) -> None:
    """The secrets API's access (5c.1), offline like every administrator command.
    A login file is read here and copied; its contents are never printed."""
    from .secrets_api import Access
    with InstanceLock(database):
        store = Store(database)
        try:
            access = Access(store, Registry(store))
            command = args.command
            if command == "vault-access":
                listed = access.listing()
                print(f"kill switch: {'SUSPENDED' if listed['suspended'] else 'off'}")
                for i in listed["identities"]:
                    print(f"identity\t{i['principal']}\tmount={i['mount']}\treads/h={i['reads_per_hour']}"
                          f"\twrites/h={i['writes_per_hour']}" + ("\tSUSPENDED" if i["suspended"] else ""))
                for g in listed["grants"]:
                    print(f"grant\t{g['principal']}\t{g['prefix']}\t{','.join(g['operations'])}"
                          f"\tapproval={g['approval']}" + ("\tpublic-route" if g["public_route"] else ""))
                for n in listed["names"]:
                    print(f"name\t{n['name']}\t{n['target']}")
            elif command == "vault-identity":
                try:
                    role_id, secret_id = args.role_id_file.read_text(), args.secret_id_file.read_text()
                except (OSError, UnicodeDecodeError) as exc:
                    raise AdminError("cannot read the AppRole login files") from exc
                access.set_identity(args.principal, f"approle-{args.mount}", role_id, secret_id, set_by="offline",
                                    backend_name=args.backend_name)
                del role_id, secret_id
                print(f"{args.principal} uses the vault as its own AppRole on approle-{args.mount}")
            elif command == "vault-identity-remove":
                access.remove_identity(args.principal)
                print(f"{args.principal} has no vault identity now")
            elif command == "vault-grant":
                access.grant(args.principal, args.prefix, [o.strip() for o in args.ops.split(",") if o.strip()],
                             approval=args.approval, public_route=args.public_route, created_by="offline")
                print(f"{args.principal} may {args.ops} below {args.prefix}"
                      + (" (also on the public route)" if args.public_route else ""))
            elif command == "vault-revoke":
                access.revoke(args.principal, args.prefix)
                print(f"{args.principal}'s grant on {args.prefix} is revoked")
            elif command == "vault-name":
                access.name(args.name, args.target)
                print(f"{args.name} -> {args.target}")
            elif command == "vault-unname":
                access.unname(args.name)
                print(f"{args.name} removed")
            elif command == "vault-limits":
                access.limits(args.principal, args.reads, args.writes)
                print(f"{args.principal}: {args.reads} reads and {args.writes} writes an hour")
            elif command in ("vault-approvals", "vault-approve", "vault-deny"):
                # 5c.4: operations held for the owner. Never a value or its MAC.
                from .vault_approvals import ApprovalError, Approvals
                approvals = Approvals(store, access.registry.audit)
                try:
                    if command == "vault-approvals":
                        for e in approvals.pending():
                            print(f"held\t{e['id']}\t{e['principal']}\t{e['operation']}\t{e['target']}"
                                  f"\tcas={e['cas'] if e['cas'] is not None else '-'}\tvia={e['interface']}/{e['route']}"
                                  f"\texpires={e['expires_at']}\treview={e['review']}")
                    else:
                        done = approvals.decide(args.id, "approve" if command == "vault-approve" else "deny",
                                                getattr(args, "review", None), admin_id="offline")
                        print(f"{done['id']}: {done['state']} ({done['principal']} {done['operation']} "
                              f"{done['target']})")
                except ApprovalError as exc:
                    raise AdminError(str(exc)) from None
            else:
                suspended = command == "vault-suspend"
                access.suspend(None if args.all else args.principal, suspended)
                print(f"{'everyone' if args.all else args.principal}: vault access "
                      f"{'suspended' if suspended else 'resumed'}")
        finally:
            store.close()


def _credential(database: Path, args) -> None:
    """Per-principal upstream credentials, offline like every administrator command:
    ``set-credential`` records a principal's own credential for a principal-mode
    upstream (read from standard input or copied from a file, never from the command
    line; or, with ``--from-vault``, a reference to the principal's own vault path,
    whose value is not read); ``credentials`` lists them (never values, a vault
    binding's reference); ``revoke-credential`` ends one."""
    from .principal_credentials import PrincipalCredentials
    with InstanceLock(database):
        store = Store(database)
        try:
            registry = Registry(store)
            credentials = PrincipalCredentials(store, registry.audit)
            if args.command == "credentials":
                for c in credentials.listing():
                    print(f"{c['id']}\t{c['state']}\tprincipal={c['principal']}\tupstream={c['upstream_id']}"
                          f"@{c['upstream_revision']}\theader={c['header']}"
                          + (f"\tscheme={c['scheme']}" if c['scheme'] else "")
                          + f"\tsource={c['reference'] or c['source']}"
                          + (f"\treason={c['reason']}" if c['reason'] else ""))
                return
            upstream = registry.active_upstream(args.namespace)
            if upstream is None:
                raise AdminError(f"no active upstream {args.namespace!r}")
            if args.command == "set-credential":
                if not registry.principal_active(args.principal):
                    raise AdminError(f"no active principal {args.principal!r}")
                if args.stdin + (args.from_file is not None) + (args.from_vault is not None) != 1:
                    raise AdminError("give the credential with exactly one of --stdin, --from-file or --from-vault")
                scheme = None if args.scheme == "" else args.scheme
                if args.from_vault is not None:
                    binding = credentials.set_reference(args.principal, upstream, args.from_vault,
                                                        header=args.header, scheme=scheme, set_by="offline")
                    print(f"credential {binding} is active for {args.principal} on {args.namespace}"
                          f" (vault:{args.from_vault}, read at each call)")
                    return
                if args.stdin:
                    secret = sys.stdin.read()
                else:
                    try:
                        secret = args.from_file.read_text()
                    except (OSError, UnicodeDecodeError) as exc:
                        raise AdminError(f"cannot read {args.from_file}") from exc
                binding = credentials.set(args.principal, upstream, secret, header=args.header, scheme=scheme,
                                          set_by="offline")
                print(f"credential {binding} is active for {args.principal} on {args.namespace}")
                return
            current = credentials.active(args.principal, upstream.id)
            if current is None or not credentials.revoke(current.id, "administrator", by="offline"):
                print(f"{args.principal} has no active credential on {args.namespace}")
                return
            print(f"revoked credential {current.id}")
        finally:
            store.close()


def _agent_identities(database: Path, args) -> None:
    """Agent identity records (AC-M1, M1-B), offline: ``agent-identities`` lists the
    associations read-only; ``agent-identity-plan`` is a genuinely read-only dry run
    that never migrates or writes the database; ``agent-identity-migrate`` validates
    the plan first and then applies it (idempotent); ``agent-identity-rollback``
    revokes what one run created, never restoring anything revoked."""
    from . import identities
    if args.command == "agent-identities":
        for a in identities.associations_database(database):
            print(f"{a['id']}\t{a['state']}\tprincipal={a['principal_id']}"
                  + (f"\tprovider={a['provider']}\taccount={a['display_name']}" if a['provider'] else "")
                  + (f"\tclient={a['client_type']}({a['attestation']})" if a['client_type'] else "")
                  + (f"\trun={a['migration_run']}" if a['migration_run'] else "")
                  + (f"\treason={a['reason']}" if a['reason'] else "")
                  + (f"\trevoked_reason={a['revoked_reason']}"
                     if a['revoked_reason'] and a['revoked_reason'] != a['reason'] else ""))
        return
    if args.command == "agent-identity-plan":
        try:
            text = args.plan.read_text()
        except (OSError, UnicodeDecodeError) as exc:
            raise AdminError(f"cannot read {args.plan}") from exc
        the_plan = identities.parse_plan(text)
        report = identities.plan_database(database, the_plan)
        for d in report.decisions:
            print(f"{d.principal_id}\t{d.action}" + (f"\treason={d.reason}" if d.reason else ""))
        print("dry run, nothing written: " + ", ".join(f"{k}={v}" for k, v in report.counts().items()))
        return
    the_plan = None
    if args.command == "agent-identity-migrate":
        try:
            text = args.plan.read_text()
        except (OSError, UnicodeDecodeError) as exc:
            raise AdminError(f"cannot read {args.plan}") from exc
        the_plan = identities.parse_plan(text)
        if database.exists():
            identities.plan_database(database, the_plan)
    with InstanceLock(database):
        store = Store(database)
        try:
            registry = Registry(store)
            if args.command == "agent-identity-rollback":
                count = identities.rollback(store, registry.audit, args.run)
                print(f"rolled back {args.run}: {count} association(s) revoked")
                return
            assert the_plan is not None
            run, report = identities.apply(store, registry.audit, the_plan)
            if report.replayed:
                orig = ", ".join(f"{k}={v}" for k, v in (report.recorded_counts or {}).items())
                print(f"replayed run {run} (no changes written; original: {orig})")
                for d in report.outstanding:
                    print(f"{d.principal_id}\toutstanding({d.action})"
                          + (f"\treason={d.reason}" if d.reason else ""))
                return
            for d in report.decisions:
                print(f"{d.principal_id}\t{d.action}" + (f"\treason={d.reason}" if d.reason else ""))
            head = f"run {run}" if run else "nothing to do"
            print(f"{head}: " + ", ".join(f"{k}={v}" for k, v in report.counts().items()))
        finally:
            store.close()


async def _hosted_delegation(database: Path, args) -> None:
    """``delegate --via`` (6b): the running gateway receives ContextBridge's answer at
    its public ``/delegation/callback`` and records the delegation; this command
    registers the request, prints the address to open, and waits for the outcome. It
    does not take the instance lock: the gateway holds it, and must be running."""
    from .contextbridge import LinkRequests, TokenFiles, callback_uri, request_link
    callback_uri(args.via)                                   # refuse a malformed origin before anything else
    probe = InstanceLock(database)
    try:
        probe.acquire()
    except StoreError as exc:
        if "another OmniLink instance" not in str(exc):
            raise
    else:
        probe.release()
        raise AdminError("OmniLink is not running, so nothing would receive ContextBridge's answer: "
                         "start it first, or link without --via (offline, with a loopback callback)")
    store = Store(database)
    try:
        registry = Registry(store)
        upstream = registry.active_upstream(args.namespace)
        if upstream is None:
            raise AdminError(f"no active upstream {args.namespace!r}")
        if not registry.principal_active(args.principal):
            raise AdminError(f"no active principal {args.principal!r}")
        devices, scopes = _delegation_request(registry, args)
        url, state = await request_link(store, registry.audit, upstream, args.principal, devices, scopes, args.via)
        print("Open this address as the ContextBridge owner, on any machine, and approve the request "
              "(choose the scopes and devices this client may use):", file=sys.stderr)
        print(url, flush=True)
        requests = LinkRequests(TokenFiles(database))
        deadline = asyncio.get_running_loop().time() + args.timeout
        while asyncio.get_running_loop().time() < deadline:
            outcome = requests.outcome(state)
            if outcome is not None and outcome.get("status") != "completing":     # 7a: claimed, not yet ended
                if outcome.get("status") == "connected":
                    print(f"delegation {outcome.get('delegation')} is active for {args.principal} on "
                          f"{args.namespace} (devices: {', '.join(outcome.get('devices') or [])})")
                    return
                raise AdminError(f"not connected: {outcome.get('reason') or outcome.get('status')}")
            await asyncio.sleep(1)
        raise AdminError("no answer from ContextBridge in time; the request expires on its own")
    finally:
        store.close()


async def _migrate(config_path: Path | None, database: Path) -> dict:
    if config_path is None:
        raise AdminError("--config is required: the file is synced one last time before the migration")
    with InstanceLock(database):
        store = Store(database)
        try:
            return await migrate(store, Registry(store), _discovery(), SyncState(), config_path, by="offline")
        finally:
            store.close()


def take_backup(database: Path, to: Path | None = None) -> str:
    """A verified backup of ``database``, online (5c-4): it is a consistent snapshot,
    checked row by row against the database it was copied from, while a running
    gateway keeps writing. Written 0600, never over an existing file."""
    import time
    from .core.store import backup_directory
    store = Store(database)
    try:
        if to is None:
            directory = backup_directory(database)
            stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            to = directory / f"backup-{stamp}.db"
            n = 1
            while to.exists():
                n += 1
                to = directory / f"backup-{stamp}-{n}.db"
        path = store.verified_backup(to)
        version = store.schema_version
    finally:
        store.close()
    return f"Verified backup: {path} (schema {version})"


def restore_backup(backup: Path, database: Path) -> str:
    """Restore ``backup`` as ``database`` (5c-4). The destination must not exist, and
    its instance lock is held throughout, so no gateway can be running on it. A backup
    of an older schema is migrated forward, after its own pre-migration backup."""
    if database.exists():
        raise StoreError(f"{database} exists; restore into a new path (move the current database aside first)")
    with InstanceLock(database):
        store = Store.restore(backup, database)
        try:
            version, kept = store.schema_version, store.pre_migration_backup
        finally:
            store.close()
    note = f"; the backup's schema was migrated forward (pre-migration copy: {kept})" if kept else ""
    return f"Restored {backup} as {database} (schema {version}){note}"


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="OmniLink offline administration: grant review and administrators")
    parser.add_argument("--config", type=Path, help="the JSON file (file mode; not read in registry mode)")
    parser.add_argument("--database", type=Path, help="default: the config path with suffix .db")
    parser.add_argument("--vault", type=Path, metavar="FILE",
                        help="the gateway's vault file (OmniLink Vault, phase 5), needed in file mode when the "
                             "configuration has vault credential references: syncing the file registers and "
                             "discovers them")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("pending", help="list grants waiting for review")
    approve_cmd = commands.add_parser("approve", help="approve one reviewed entry")
    approve_cmd.add_argument("client")
    approve_cmd.add_argument("capability")
    approve_cmd.add_argument("--review", required=True, help="the review token shown by pending")
    reject_cmd = commands.add_parser("reject", help="record that a suspended grant is not approved")
    reject_cmd.add_argument("grant_id", type=int)
    create = commands.add_parser("create-admin", help="create a management API administrator (prints its token once)")
    create.add_argument("admin_id")
    create.add_argument("--role", choices=ROLES, required=True)
    create.add_argument("--expires", help="ISO 8601 time with a timezone")
    for name, text in (("rotate-admin", "issue a new token (prints it once); the old one stops working"),
                       ("enable-admin", "enable an administrator"),
                       ("disable-admin", "disable an administrator"),
                       ("revoke-admin", "disable an administrator and remove its token")):
        commands.add_parser(name, help=text).add_argument("admin_id")
    expiry = commands.add_parser("set-admin-expiry", help="set or clear an administrator's expiry")
    expiry.add_argument("admin_id")
    expiry.add_argument("expires", help="ISO 8601 time with a timezone, or 'none'")
    role = commands.add_parser("set-admin-role", help="change an administrator's role")
    role.add_argument("admin_id")
    role.add_argument("role", choices=ROLES)
    commands.add_parser("list-admins", help="list administrators (never tokens)")
    login = commands.add_parser("set-admin-login", help="set an administrator's passphrase and authenticator, "
                                                         "used to approve OAuth clients (prints the TOTP secret once)")
    login.add_argument("admin_id")
    login.add_argument("--passphrase-stdin", action="store_true", help="read the passphrase from standard input")
    commands.add_parser("clear-admin-login", help="remove an administrator's passphrase and authenticator") \
        .add_argument("admin_id")
    commands.add_parser("oauth-clients", help="list registered OAuth clients")
    commands.add_parser("oauth-grants", help="list OAuth grants (never tokens)")
    commands.add_parser("revoke-oauth-grant", help="revoke an OAuth grant and every token it issued") \
        .add_argument("grant_id")
    delegate = commands.add_parser("delegate", help="link a principal to a ContextBridge upstream through "
                                                    "ContextBridge's own consent (4e)")
    delegate.add_argument("principal")
    delegate.add_argument("namespace")
    delegate.add_argument("--device", action="append", help="a device OmniLink lets this principal name "
                                                            "(repeatable; default local)")
    delegate.add_argument("--scope", action="append", help="a ContextBridge scope to request (repeatable; "
                                                           "default computer:read); the owner decides at consent")
    delegate.add_argument("--profile", help="fill in the devices and scopes not given from this mission profile's "
                                            "ContextBridge template (a profile assigned to the principal)")
    delegate.add_argument("--timeout", type=float, default=600.0, help="seconds to wait for the approval")
    delegate.add_argument("--via", metavar="ORIGIN",
                          help="OmniLink's public origin (for example https://omnilink.example.com): ContextBridge "
                               "answers at its /delegation/callback, which the running gateway serves, and the "
                               "owner's browser shows the result there. OmniLink must be running (6b)")
    commands.add_parser("delegations", help="list ContextBridge delegations (never tokens)")
    revoke_delegation = commands.add_parser("revoke-delegation", help="end a principal's ContextBridge delegation")
    revoke_delegation.add_argument("principal")
    revoke_delegation.add_argument("namespace")
    set_credential = commands.add_parser("set-credential", help="record a principal's own credential for a "
                                                                "principal-mode upstream (replaces any active one)")
    set_credential.add_argument("principal")
    set_credential.add_argument("namespace")
    source = set_credential.add_mutually_exclusive_group()
    source.add_argument("--stdin", action="store_true", help="read the credential from standard input")
    source.add_argument("--from-file", type=Path, metavar="PATH",
                        help="copy the credential from this file (OmniLink keeps its own 0600 copy)")
    source.add_argument("--from-vault", metavar="REF",
                        help="the principal's own vault path, omnilink/upstreams/<namespace>/principals/"
                             "<principal>#<field> (needs --vault; only the reference is checked, the value is "
                             "read at each call)")
    set_credential.add_argument("--header", default="Authorization", help="the request header (default "
                                                                          "Authorization)")
    set_credential.add_argument("--scheme", default="Bearer", help='the scheme before the value (default Bearer; '
                                                                   '"" for none)')
    commands.add_parser("credentials", help="list per-principal upstream credentials (never values)")
    revoke_credential = commands.add_parser("revoke-credential", help="end a principal's credential on an upstream")
    revoke_credential.add_argument("principal")
    revoke_credential.add_argument("namespace")
    commands.add_parser("agent-identities", help="list agent identity associations (AC-M1, M1-B)")
    for name, text in (("agent-identity-plan", "dry run: what a principal migration plan would do; writes nothing"),
                       ("agent-identity-migrate", "apply a principal migration plan (idempotent)")):
        commands.add_parser(name, help=text).add_argument("plan", type=Path)
    commands.add_parser("agent-identity-rollback", help="revoke the associations one migration run created; "
                                                        "nothing revoked is ever restored").add_argument("run")
    # OmniLink Vault, phase 5c.1: who may use the secrets API, and how.
    identity = commands.add_parser("vault-identity", help="record a principal's backend AppRole (from vault_admin "
                                                          "add-principal); OmniLink keeps its own 0600 copies")
    identity.add_argument("principal")
    identity.add_argument("mount", choices=("agents", "services"))
    identity.add_argument("--role-id-file", type=Path, required=True, metavar="PATH")
    identity.add_argument("--secret-id-file", type=Path, required=True, metavar="PATH")
    identity.add_argument("--backend-name", metavar="NAME",
                          help="vault_admin's name for it (add-principal KIND NAME), if not the principal id; "
                               "the Access page syncs the entity principal-NAME's g-* memberships")
    commands.add_parser("vault-identity-remove", help="remove a principal's backend identity") \
        .add_argument("principal")
    vgrant = commands.add_parser("vault-grant", help="let a principal use secrets below a prefix (default deny)")
    vgrant.add_argument("principal")
    vgrant.add_argument("prefix", help="secret/<project>/[<path>/]")
    vgrant.add_argument("--ops", required=True, help="comma-separated: list, read, write, delete")
    vgrant.add_argument("--approval", choices=("none", "writes", "reads"), default="none",
                        help="hold writes, or reads and writes, for the owner's approval (5c.4; refused until then)")
    vgrant.add_argument("--public-route", action="store_true",
                        help="also usable by OAuth callers (the cloud agents' public route) through the MCP vault "
                             "tools (5c.3); off by default")
    vrevoke = commands.add_parser("vault-revoke", help="end a principal's grant on a prefix")
    vrevoke.add_argument("principal")
    vrevoke.add_argument("prefix")
    vname = commands.add_parser("vault-name", help="map a flat name (jarvis-secret style) to a path and field")
    vname.add_argument("name")
    vname.add_argument("target", help="secret/<project>/<path>#<field>")
    commands.add_parser("vault-unname", help="remove a flat name").add_argument("name")
    vlimits = commands.add_parser("vault-limits", help="a principal's hourly limits (defaults 120 reads, 30 writes)")
    vlimits.add_argument("principal")
    vlimits.add_argument("--reads", type=int, required=True)
    vlimits.add_argument("--writes", type=int, required=True)
    for name, text in (("vault-suspend", "suspend a principal's vault access, or everyone's with --all"),
                       ("vault-resume", "resume a principal's vault access, or everyone's with --all")):
        command = commands.add_parser(name, help=text)
        who = command.add_mutually_exclusive_group(required=True)
        who.add_argument("principal", nargs="?")
        who.add_argument("--all", action="store_true")
    commands.add_parser("vault-access", help="list vault identities, grants, names and limits (never secrets)")
    # 5c.4: operations held for the owner's approval.
    commands.add_parser("vault-approvals", help="list operations held for the owner's approval (never values)")
    vapprove = commands.add_parser("vault-approve", help="approve one held operation exactly as listed")
    vapprove.add_argument("id")
    vapprove.add_argument("--review", required=True, help="the review token vault-approvals printed for it")
    commands.add_parser("vault-deny", help="deny one held operation").add_argument("id")
    commands.add_parser("migrate-to-registry",
                        help="move the configuration into the registry for good (verified backup first)")
    backup_cmd = commands.add_parser("backup", help="a verified backup, taken online: the gateway may keep "
                                                    "running (5c-4)")
    backup_cmd.add_argument("--to", type=Path, help="the new backup file (default: <database>.backups/"
                                                    "backup-<time>.db); never overwritten")
    restore_cmd = commands.add_parser("restore", help="restore a backup as --database, which must not exist; "
                                                      "no gateway may be running on it (5c-4)")
    restore_cmd.add_argument("backup", type=Path)
    args = parser.parse_args(argv)

    if args.database is None and args.config is None:
        parser.error("--config or --database is required")
    if args.vault is not None:
        from . import vault
        try:
            vault.configure(vault.load_file(args.vault))
        except vault.VaultConfigError as exc:
            sys.exit(f"Invalid --vault file: {exc}")
    database = args.database or default_database(args.config)
    if args.command in ADMIN_COMMANDS:
        try:
            _identities(database, args)
        except (AdminIdentityError, LoginError, OAuthStateError, StoreError, ValueError) as exc:
            sys.exit(f"Refused: {exc}")
        return
    if args.command == "restore":
        try:
            print(restore_backup(args.backup, database))
        except StoreError as exc:
            sys.exit(f"Refused: {exc}")
        return
    if not database.exists():
        sys.exit("No registry database; start the gateway once first")
    if args.command == "backup":
        try:
            print(take_backup(database, args.to))
        except (OSError, StoreError) as exc:
            sys.exit(f"Refused: {exc}")
        return
    if args.command in ("set-credential", "credentials", "revoke-credential"):
        from .principal_credentials import CredentialError
        try:
            _credential(database, args)
        except (AdminError, CredentialError, RegistryError, StoreError) as exc:
            sys.exit(f"Refused: {exc}")
        return
    if args.command in ("agent-identities", "agent-identity-plan", "agent-identity-migrate",
                        "agent-identity-rollback"):
        from .identities import IdentityError
        try:
            _agent_identities(database, args)
        except (AdminError, IdentityError, RegistryError, StoreError) as exc:
            sys.exit(f"Refused: {exc}")
        return
    if args.command.startswith("vault-"):
        from .principal_credentials import CredentialError
        from .secrets_api import AccessError
        try:
            _vault_access(database, args)
        except (AccessError, AdminError, CredentialError, RegistryError, StoreError) as exc:
            sys.exit(f"Refused: {exc}")
        return
    if args.command in ("delegate", "delegations", "revoke-delegation"):
        from .contextbridge import DelegationError
        try:
            asyncio.run(_delegation(database, args))
        except (AdminError, DelegationError, RegistryError, StoreError, TimeoutError) as exc:
            sys.exit(f"Refused: {exc}")
        return
    if args.command == "migrate-to-registry":
        try:
            result = asyncio.run(_migrate(args.config, database))
        except MigrationError as exc:
            names = f" ({', '.join(exc.namespaces)})" if exc.namespaces else ""
            sys.exit(f"Refused: {exc}{names}")
        except (AdminError, ConfigError, RegistryError, StoreError) as exc:
            sys.exit(f"Refused: {exc}")
        if result["migrated"]:
            print(f"Registry mode: the configuration is now owned by the registry; {args.config} is no "
                  f"longer read.\nVerified backup: {result['backup']} (in {database}.backups/)")
        else:
            print("Already in registry mode; nothing changed.")
        return

    def act(registry: Registry, config: dict, stale: frozenset[str]) -> None:
        for namespace in sorted(stale):
            print(f"warning: discovery of {namespace} failed; its entries cannot be approved now",
                  file=sys.stderr)
        if args.command == "pending":
            listed = pending(registry, config) if config is not None else pending_registry(registry)
            entries = [p for p in listed if _second(p.capability)[0] not in stale]
            for p in entries:
                print(f"{p.principal}\t{p.capability}\t{p.state}\treview={p.review}"
                      f"\trevision={p.revision}\tupstream_revision={p.upstream_revision}"
                      + (f"\tgrants={','.join(map(str, p.grant_ids))}" if p.grant_ids else "")
                      + (f"\treason={p.reason}" if p.reason else ""))
            if not entries:
                print("nothing to review")
        elif args.command == "approve":
            approval = approve if config is not None else \
                (lambda r, _c, *a: approve_entry(r, *a, suspended_only=True))
            for line in approval(registry, config, args.client, args.capability, args.review, stale):
                print(line)
        else:
            reject(registry, args.grant_id)
            print(f"rejected grant {args.grant_id}")

    try:
        asyncio.run(_offline(args.config, database, act))
    except (AdminError, ConfigError, RegistryError, StoreError) as exc:
        sys.exit(f"Refused: {exc}")


if __name__ == "__main__":
    main()
