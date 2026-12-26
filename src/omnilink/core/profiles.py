"""Mission profiles, individual principal restrictions and permission mirroring.

A **mission profile** is a reusable, administrator-defined set of permissions:
upstream access, capabilities and A2A agents it allows, targets it explicitly denies,
device limits for ContextBridge upstreams, and ContextBridge scope templates. Profiles
are assigned to principals; a principal may hold several. Nothing here is a second
authorization path: the one evaluator (``policy``) reads a principal's profile
permissions beside its grants, so discovery and invocation stay one decision on every
front end (architecture invariant 3).

**Bound to reviewed authority.** Every allow in a profile names the authority an
administrator reviewed (upstream ID and revision, capability revision and activation,
as ``/capabilities`` and ``/agents`` show it), exactly like a grant. The evaluator checks
that authority against the current catalogue on every decision, so a profile never
carries a capability past a change (invariant 1): a changed, removed or replaced
capability is **stale** in every profile that names it, and confers nothing until a new
profile version binds the new authority. Newly discovered capabilities are never added
to a profile automatically.

**Versions.** A profile's content lives in immutable versions; editing adds one.
Duplicating copies a version into a new profile; retiring freezes a profile for good
(it can no longer be edited, assigned or brought back, and its allows stop applying at
once; its denies and device limits stay until each assignment is removed).

**Assignments are pinned to the version approved for them.** What an assignment gives
is computed from the version approved for it and every later one, up to the profile's
current version:

- allows: only those in all of them (same target and authority), with the scopes all give;
- denies: those of any;
- device limits: the intersection of all.

So restrictions in a new version reach every assigned principal at once, and additions
reach none until the assignment is approved again (``upgrade``), which is a reviewed
expansion. Undoing a restriction is an addition too: a version that puts back what an
earlier one took away gives it to no assigned principal until then. An assignment can also be narrowed for one principal (``restrictions``:
``exclude`` targets, an allowlist of ``namespaces``, tighter ``devices``).

**Individual principal restrictions** (``restrict``) apply to everything a principal
holds: its own grants, its groups' and its profiles'. Their denies are explicit denies,
and deny takes precedence at every level (invariant 2). Device limits only ever narrow
what a ContextBridge delegation lets the principal name; OmniLink cannot widen a
delegation, and ContextBridge enforces its own grant independently.

**Explicit authorization for every expansion.** Every change is planned before it is
applied: the planner applies it inside a transaction, compares each affected principal's
authority before and after, and rolls back (``preview``). A plan lists additions,
restrictions, conflicts and stale entries per principal, and carries a review token, a
digest of all of it. Applying recomputes the plan inside the applying transaction; a
plan with any addition commits only with the review token of an identical plan, so an
administrator has seen exactly what is granted. Restriction-only plans need no token.
Profile edits and retirement never expand anyone's permissions (checked on every edit).

**Mirroring** copies selected active permissions from one principal to another: its own
current grants, its profile assignments and, if asked, its restrictions, optionally only
for some namespaces. It is planned and applied like any change, atomically. It never
copies credentials, OAuth grants or tokens, delegations or identities: the target keeps
its own, and a mirrored capability that needs a delegation stays unusable until the
target links its own through ContextBridge's consent.

Everything is audited in the transaction that makes it, metadata only.
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable

from ..capabilities import NAMESPACE, CapabilityError, agent_id, parse_agent_id, parse_capability
from ..identifiers import PRINCIPAL_ID
from .audit import now
from .model import canonical_json
from .registry import Registry, RegistryError

NAME = PRINCIPAL_ID                                        # profile names: [a-z][a-z0-9-]{0,63}
# The same grammars as ContextBridge's device names and scopes (``contextbridge``),
# kept here so the core does not import an adapter.
DEVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
CB_SCOPE = re.compile(r"[a-z]+:[a-z_]+")
GRANT_SCOPE = re.compile(r"[A-Za-z0-9:._/-]{1,64}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_UPSTREAM_ID = re.compile(r"[0-9a-f-]{32,36}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
MAX_ALLOWS = 256
MAX_TARGETS = 256
MAX_NAMESPACES = 32
MAX_DEVICES = 64
MAX_SCOPES = 32
MAX_DESCRIPTION = 500
MAX_CHANGES = 64
KINDS = ("upstream", "capability", "agent")
_AUTHORITY = ("upstream_id", "upstream_revision", "capability_revision", "activation")


class ProfileError(ValueError):
    """A refused profile operation. Messages are fixed text: never a request value."""
    status = 400


class ProfileNotFound(ProfileError):
    status = 404


class ProfileConflict(ProfileError):
    status = 409


class ReviewRequired(ProfileConflict):
    """The change expands permissions and was not applied with its plan's review token."""


class _Preview(Exception):
    """Raised inside a transaction to roll it back and return the plan computed in it."""

    def __init__(self, plan: dict):
        super().__init__("preview")
        self.plan = plan


# -- parsing (requests and stored definitions) ----------------------------------------------------------

def _namespace_of(kind: str, target: str) -> str:
    return parse_capability(target)[1] if kind == "capability" else target


def _int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _authority(value: Any, kind: str) -> tuple:
    """A reviewed authority, as ``/capabilities`` (capabilities), ``/agents`` (agents) or
    ``/upstreams`` (upstream access: its ``id`` and ``revision``) show it."""
    if not isinstance(value, dict) or set(value) - set(_AUTHORITY):
        raise ProfileError("authority must be the authority read from /capabilities, /agents or /upstreams")
    upstream_id, revision = value.get("upstream_id"), value.get("upstream_revision")
    capability_revision, activation = value.get("capability_revision"), value.get("activation")
    if not isinstance(upstream_id, str) or not _UPSTREAM_ID.fullmatch(upstream_id) or not _int(revision) \
            or revision < 1:
        raise ProfileError("authority must be the authority read from /capabilities, /agents or /upstreams")
    if kind == "upstream":
        ok = capability_revision is None and activation is None
    elif kind == "agent":
        ok = isinstance(capability_revision, str) and bool(_HEX64.fullmatch(capability_revision)) \
            and activation is None
    else:
        ok = isinstance(capability_revision, str) and bool(_HEX64.fullmatch(capability_revision)) \
            and _int(activation)
    if not ok:
        raise ProfileError("authority must be the authority read from /capabilities, /agents or /upstreams")
    return upstream_id, revision, capability_revision, activation


def _grant_scopes(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > MAX_SCOPES \
            or not all(isinstance(s, str) and GRANT_SCOPE.fullmatch(s) for s in value):
        raise ProfileError("scopes must be a list of at most 32 scope names")
    return tuple(sorted(set(value)))


def _allow(item: Any) -> tuple[str, str, tuple, tuple]:
    if not isinstance(item, dict):
        raise ProfileError("each allow must be an object")
    if "kind" in item:
        # The form ``GET /profiles/{name}`` shows, which can be sent back: ``current`` is a
        # read-only marker (ignored), and an agent's target is shown as its agent ID.
        if set(item) - {"kind", "target", "authority", "scopes", "current"} \
                or not {"kind", "target", "authority"} <= set(item) or not isinstance(item.get("current", True), bool):
            raise ProfileError("an allow is {kind, target, authority, scopes} or {capability or upstream, "
                               "authority, scopes}")
        kind, target = item["kind"], item["target"]
        if kind not in KINDS:
            raise ProfileError("an allow's kind is upstream, capability or agent")
        if kind == "agent" and parse_agent_id(target) is not None:
            target = parse_agent_id(target)
    elif "capability" in item:
        if set(item) - {"capability", "authority", "scopes"} or "authority" not in item:
            raise ProfileError("an allow is {kind, target, authority, scopes} or {capability or upstream, "
                               "authority, scopes}")
        agent = parse_agent_id(item["capability"])
        kind, target = ("agent", agent) if agent is not None else ("capability", item["capability"])
    elif "upstream" in item:
        if set(item) - {"upstream", "authority", "scopes"} or "authority" not in item:
            raise ProfileError("an allow is {kind, target, authority, scopes} or {capability or upstream, "
                               "authority, scopes}")
        kind, target = "upstream", item["upstream"]
    else:
        raise ProfileError("an allow is {kind, target, authority, scopes} or {capability or upstream, "
                           "authority, scopes}")
    if kind in ("upstream", "agent"):
        if not isinstance(target, str) or not NAMESPACE.fullmatch(target):
            raise ProfileError("an allow names a namespace, a capability ID or an agent ID")
    else:
        try:
            parse_capability(target)
        except (CapabilityError, TypeError) as exc:
            raise ProfileError("an allow names a namespace, a capability ID or an agent ID") from exc
    return kind, target, _authority(item["authority"], kind), _grant_scopes(item.get("scopes", []))


def _allows(value: Any) -> dict[tuple[str, str], tuple[tuple, tuple]]:
    """``(kind, target) -> (authority, scopes)``. A capability or agent implies access to its
    upstream at the same upstream authority (as ``POST /grants`` grants both)."""
    if not isinstance(value, list) or len(value) > MAX_ALLOWS:
        raise ProfileError("allow must be a list of at most 256 entries")
    entries: dict[tuple[str, str], tuple[tuple, tuple]] = {}
    for item in value:
        kind, target, authority, scopes = _allow(item)
        if (kind, target) in entries:
            raise ProfileError("an allow is listed twice")
        entries[(kind, target)] = (authority, scopes)
    for (kind, target), (authority, _) in list(entries.items()):
        if kind == "upstream":
            continue
        implied = (authority[0], authority[1], None, None)
        key = ("upstream", _namespace_of(kind, target))
        if key not in entries:
            entries[key] = (implied, ())
        elif entries[key][0] != implied:
            raise ProfileError("a capability's upstream authority differs from the upstream access in the profile")
    if len(entries) > MAX_ALLOWS:
        raise ProfileError("allow must be a list of at most 256 entries")
    return entries


def _target(value: Any, *, agents: bool) -> tuple[str, str]:
    """A deny or exclusion target: a namespace, a capability ID or an agent ID. An agent ID
    is its namespace for a deny (the evaluator denies an agent by its namespace)."""
    if isinstance(value, str):
        agent = parse_agent_id(value)
        if agent is not None:
            return ("agent", agent) if agents else ("upstream", agent)
        if NAMESPACE.fullmatch(value):
            return "upstream", value
        try:
            parse_capability(value)
            return "capability", value
        except CapabilityError:
            pass
    raise ProfileError("targets must be namespaces, capability IDs or agent IDs")


def _targets(value: Any, *, agents: bool = False) -> frozenset[tuple[str, str]]:
    if not isinstance(value, list) or len(value) > MAX_TARGETS:
        raise ProfileError("deny and exclude must be lists of at most 256 targets")
    return frozenset(_target(v, agents=agents) for v in value)


def _devices(value: Any) -> dict[str, frozenset[str]]:
    if not isinstance(value, dict) or len(value) > MAX_NAMESPACES:
        raise ProfileError("devices must map at most 32 namespaces to lists of device names")
    out = {}
    for namespace, devices in value.items():
        if not isinstance(namespace, str) or not NAMESPACE.fullmatch(namespace) or not isinstance(devices, list) \
                or len(devices) > MAX_DEVICES or not all(isinstance(d, str) and DEVICE.fullmatch(d) for d in devices):
            raise ProfileError("devices must map at most 32 namespaces to lists of device names")
        out[namespace] = frozenset(devices)
    return out


def _templates(value: Any, devices: dict[str, frozenset[str]]) -> dict[str, dict]:
    """ContextBridge scope templates: what to request when linking a delegation. Only a
    request: ContextBridge's owner approves the delegation in ContextBridge's own consent."""
    if not isinstance(value, dict) or len(value) > MAX_NAMESPACES:
        raise ProfileError("contextbridge must map at most 32 namespaces to {scopes, devices} templates")
    out = {}
    for namespace, template in value.items():
        if not isinstance(namespace, str) or not NAMESPACE.fullmatch(namespace) or not isinstance(template, dict) \
                or set(template) - {"scopes", "devices"}:
            raise ProfileError("contextbridge must map at most 32 namespaces to {scopes, devices} templates")
        scopes, wanted = template.get("scopes", []), template.get("devices", [])
        if not isinstance(scopes, list) or len(scopes) > MAX_SCOPES \
                or not all(isinstance(s, str) and CB_SCOPE.fullmatch(s) for s in scopes):
            raise ProfileError("a template's scopes must be ContextBridge scopes")
        if not isinstance(wanted, list) or len(wanted) > MAX_DEVICES \
                or not all(isinstance(d, str) and DEVICE.fullmatch(d) for d in wanted):
            raise ProfileError("a template's devices must be device names")
        if namespace in devices and not set(wanted) <= devices[namespace]:
            raise ProfileError("a template asks for a device the profile's device limits do not permit")
        out[namespace] = {"scopes": sorted(set(scopes)), "devices": sorted(set(wanted))}
    return out


def _description(value: Any) -> str:
    if not isinstance(value, str) or len(value) > MAX_DESCRIPTION or _CONTROL.search(value):
        raise ProfileError("description must be text of at most 500 characters without control characters")
    return value


DEFINITION_FIELDS = frozenset({"description", "allow", "deny", "devices", "contextbridge"})


@dataclass(frozen=True)
class Definition:
    """One profile version, parsed. Shared between callers: never mutated."""
    description: str
    allows: dict          # (kind, target) -> (authority, scopes)
    denies: frozenset     # (kind, target); kind upstream or capability
    devices: dict         # namespace -> frozenset of devices
    templates: dict       # namespace -> {"scopes": [...], "devices": [...]}

    def canonical(self) -> dict:
        return {"description": self.description,
                "allow": [{"kind": k, "target": t, "authority": dict(zip(_AUTHORITY, a)), "scopes": list(s)}
                          for (k, t), (a, s) in sorted(self.allows.items())],
                "deny": [{"kind": k, "target": t} for k, t in sorted(self.denies)],
                "devices": {ns: sorted(d) for ns, d in sorted(self.devices.items())},
                "contextbridge": {ns: self.templates[ns] for ns in sorted(self.templates)}}


def parse_definition(value: Any) -> Definition:
    """A profile definition from a request (or a stored version): strict and bounded."""
    if not isinstance(value, dict):
        raise ProfileError("a profile definition must be an object")
    if set(value) - DEFINITION_FIELDS:
        raise ProfileError("unknown profile fields; allowed: allow, contextbridge, deny, description, devices")
    devices = _devices(value.get("devices", {}))
    deny = value.get("deny", [])
    if isinstance(deny, list) and any(isinstance(d, dict) for d in deny):      # the stored form
        if not all(isinstance(d, dict) and set(d) == {"kind", "target"} and d["kind"] in ("upstream", "capability")
                   for d in deny):
            raise ProfileError("deny and exclude must be lists of at most 256 targets")
        deny = [d["target"] for d in deny]
    return Definition(_description(value.get("description", "")), _allows(value.get("allow", [])),
                      _targets(deny), devices, _templates(value.get("contextbridge", {}), devices))


@dataclass(frozen=True)
class AssignmentRestrictions:
    exclude: frozenset = frozenset()          # (kind, target); a namespace excludes all of it
    namespaces: frozenset | None = None       # an allowlist; None: every namespace
    devices: dict = field(default_factory=dict)

    def canonical(self) -> dict:
        return {"exclude": [_show(k, t) for k, t in sorted(self.exclude)],
                "namespaces": None if self.namespaces is None else sorted(self.namespaces),
                "devices": {ns: sorted(d) for ns, d in sorted(self.devices.items())}}

    def excludes(self, kind: str, target: str) -> bool:
        namespace = _namespace_of(kind, target)
        if self.namespaces is not None and namespace not in self.namespaces:
            return True
        return ("upstream", namespace) in self.exclude or (kind, target) in self.exclude


def parse_assignment_restrictions(value: Any) -> AssignmentRestrictions:
    if value is None:
        return AssignmentRestrictions()
    if not isinstance(value, dict) or set(value) - {"exclude", "namespaces", "devices"}:
        raise ProfileError("assignment restrictions are {exclude, namespaces, devices}")
    namespaces = value.get("namespaces")
    if namespaces is not None and (not isinstance(namespaces, list) or len(namespaces) > MAX_TARGETS or not all(
            isinstance(n, str) and NAMESPACE.fullmatch(n) for n in namespaces)):
        raise ProfileError("namespaces must be a list of namespaces, or null")
    return AssignmentRestrictions(_targets(value.get("exclude", []), agents=True),
                                  None if namespaces is None else frozenset(namespaces),
                                  _devices(value.get("devices", {})))


@dataclass(frozen=True)
class PrincipalRestrictions:
    deny: frozenset = frozenset()
    devices: dict = field(default_factory=dict)

    def canonical(self) -> dict:
        return {"deny": [_show(k, t) for k, t in sorted(self.deny)],
                "devices": {ns: sorted(d) for ns, d in sorted(self.devices.items())}}

    def empty(self) -> bool:
        return not self.deny and not self.devices


def parse_principal_restrictions(value: Any) -> PrincipalRestrictions:
    if value is None:
        return PrincipalRestrictions()
    if not isinstance(value, dict) or set(value) - {"deny", "devices"}:
        raise ProfileError("principal restrictions are {deny, devices}")
    return PrincipalRestrictions(_targets(value.get("deny", [])), _devices(value.get("devices", {})))


def _show(kind: str, target: str) -> str:
    """A target as an administrator writes it: a namespace, a capability ID or an agent ID."""
    return agent_id(target) if kind == "agent" else target


# Parsed stored content, by its exact text: versions are immutable and the text is what
# is hashed, so a cached parse can never stand for other content.
_PARSED: dict[str, Any] = {}
_PARSED_LIMIT = 4096


def _cached(text: str, parse: Callable[[Any], Any]) -> Any:
    key = parse.__name__ + "\0" + text
    found = _PARSED.get(key)
    if found is None:
        found = parse(json.loads(text))
        if len(_PARSED) >= _PARSED_LIMIT:
            _PARSED.clear()
        _PARSED[key] = found
    return found


def _version(conn, profile_id: str, version: int) -> Definition:
    row = conn.execute("SELECT definition, digest FROM mission_profile_versions WHERE profile_id = ? AND version = ?",
                       (profile_id, version)).fetchone()
    if row is None:
        raise ProfileError("a profile version is missing")
    if hashlib.sha256(row["definition"].encode()).hexdigest() != row["digest"]:
        raise ProfileError("a profile version does not match its digest")       # fail closed
    return _cached(row["definition"], parse_definition)


# -- what a principal holds -----------------------------------------------------------------------------

@dataclass(frozen=True)
class Contribution:
    """What one assignment (or the principal's own restrictions) contributes."""
    source: str
    allows: dict          # (kind, target) -> (authority, scopes)
    denies: frozenset
    devices: dict
    stale_candidates: tuple = ()


def _intersect(*maps: dict) -> dict[str, frozenset[str]]:
    out: dict[str, frozenset[str]] = {}
    for m in maps:
        for namespace, devices in m.items():
            out[namespace] = out[namespace] & devices if namespace in out else frozenset(devices)
    return out


def _assignment(versions: list[Definition], active: bool, restrictions: AssignmentRestrictions,
                source: str) -> Contribution:
    """``versions``: the approved version and every later one. Each can only take away, so
    a version that undoes an earlier restriction gives nothing back by itself."""
    allows = {}
    if active:
        for key, (authority, scopes) in versions[0].allows.items():
            found = [v.allows.get(key) for v in versions]
            if any(f is None or f[0] != authority for f in found) or restrictions.excludes(*key):
                continue
            allows[key] = (authority, tuple(sorted(set(scopes).intersection(*(f[1] for f in found)))))
    return Contribution(source, allows, frozenset().union(*(v.denies for v in versions)),
                        _intersect(*(v.devices for v in versions), restrictions.devices))


def contributions(conn, principal_id: str) -> list[Contribution]:
    """Every profile assignment of the principal, and its individual restrictions."""
    out = []
    for r in conn.execute(
            "SELECT a.approved_version, a.restrictions, p.id AS profile_id, p.name, p.state, p.current_version"
            " FROM mission_profile_assignments a JOIN mission_profiles p ON p.id = a.profile_id"
            " WHERE a.principal_id = ? AND a.state = 'active' ORDER BY p.name", (principal_id,)).fetchall():
        versions = [_version(conn, r["profile_id"], v)
                    for v in range(r["approved_version"], r["current_version"] + 1)]
        out.append(_assignment(versions, r["state"] == "active",
                               _cached(r["restrictions"], parse_assignment_restrictions),
                               f"profile:{r['name']}@{r['approved_version']}"))
    row = conn.execute("SELECT restrictions FROM principal_restrictions WHERE principal_id = ?",
                       (principal_id,)).fetchone()
    if row is not None:
        restrictions = _cached(row["restrictions"], parse_principal_restrictions)
        out.append(Contribution("restrictions", {}, restrictions.deny, restrictions.devices))
    return out


def policy_rows(conn, principal_id: str) -> list[dict]:
    """The principal's profile permissions and restrictions, in the shape of grant rows, for
    the evaluator: it checks each allow's authority against the current catalogue exactly
    as it checks a grant's, and applies every deny first."""
    rows = []
    for c in contributions(conn, principal_id):
        for (kind, target), (authority, scopes) in c.allows.items():
            rows.append({"effect": "allow", "target_kind": kind, "target": target, "upstream_id": authority[0],
                         "upstream_revision": authority[1], "capability_revision": authority[2],
                         "capability_activation": authority[3], "scopes": canonical_json(list(scopes))})
        for kind, target in c.denies:
            rows.append({"effect": "deny", "target_kind": kind, "target": target, "upstream_id": None,
                         "upstream_revision": None, "capability_revision": None, "capability_activation": None,
                         "scopes": "[]"})
    return rows


def device_limit(conn, principal_id: str, namespace: str) -> frozenset[str] | None:
    """The devices the principal's profiles and restrictions let it name on this
    ContextBridge namespace (their intersection), or None if none limits it. Only ever
    narrows the principal's delegation, which ContextBridge also enforces on its own."""
    limits = [c.devices[namespace] for c in contributions(conn, principal_id) if namespace in c.devices]
    return frozenset.intersection(*limits) if limits else None


@dataclass
class AuthoritySet:
    """Everything a principal holds, at the level of authority (not of decisions): its
    allows that are bound to current authority, its explicit denies and its device limits,
    each with where it comes from. A disabled upstream or principal does not remove an
    allow from here: re-enabling it needs no review, so the allow is held authority."""
    allows: dict = field(default_factory=dict)          # (kind, target, authority) -> frozenset(scopes)
    sources: dict = field(default_factory=dict)         # same key -> set of sources
    denies: dict = field(default_factory=dict)          # (kind, target) -> set of sources
    devices: dict = field(default_factory=dict)         # namespace -> frozenset
    device_sources: dict = field(default_factory=dict)  # namespace -> {source: frozenset}
    stale: list = field(default_factory=list)
    unapplied: list = field(default_factory=list)       # limited namespaces no ContextBridge upstream has


def _limitable(conn, namespace: str) -> bool:
    """Whether device limits do anything on this namespace: only a registered ContextBridge
    upstream has devices (``contextbridge.is_contextbridge``; the core imports no adapter)."""
    row = conn.execute("SELECT destination FROM upstreams WHERE namespace = ? AND state = 'active'",
                       (namespace,)).fetchone()
    return row is not None and json.loads(row["destination"]).get("transport") == "contextbridge"


def _unapplied(conn, namespaces) -> list[str]:
    return sorted(ns for ns in namespaces if not _limitable(conn, ns))


def _normalized(kind: str, target: str, authority: tuple) -> tuple[str, str, tuple]:
    if kind == "upstream":
        authority = (authority[0], authority[1], None, None)
    elif kind == "agent":
        authority = (authority[0], authority[1], authority[2], None)
    return kind, target, authority


def authority_set(conn, registry: Registry, principal_id: str) -> AuthoritySet:
    s = AuthoritySet()
    current: dict[tuple[str, str], tuple | None] = {}

    def live(kind: str, target: str, authority: tuple) -> bool:
        if (kind, target) not in current:
            try:
                current[(kind, target)] = registry.binding_for(kind, target).authority()
            except RegistryError:
                current[(kind, target)] = None
        return current[(kind, target)] == authority

    def allow(kind, target, authority, scopes, source):
        key = _normalized(kind, target, authority)
        s.allows[key] = s.allows.get(key, frozenset()) | frozenset(scopes)
        s.sources.setdefault(key, set()).add(source)

    def deny(kind, target, source):
        key = ("upstream", target) if kind == "agent" else (kind, target)
        s.denies.setdefault(key, set()).add(source)

    groups = [r["group_id"] for r in conn.execute("SELECT group_id FROM group_members WHERE principal_id = ?",
                                                  (principal_id,))]
    subjects = [("principal", principal_id)] + [("group", g) for g in groups]
    clause = " OR ".join("(subject_kind = ? AND subject_id = ?)" for _ in subjects)
    for g in conn.execute(f"SELECT * FROM grants WHERE state = 'active' AND ({clause}) ORDER BY id",
                          tuple(v for pair in subjects for v in pair)):
        source = "direct" if g["subject_kind"] == "principal" else f"group:{g['subject_id']}"
        if g["effect"] == "deny":
            deny(g["target_kind"], g["target"], source)
            continue
        authority = _normalized(g["target_kind"], g["target"], (g["upstream_id"], g["upstream_revision"],
                                                                 g["capability_revision"],
                                                                 g["capability_activation"]))[2]
        if live(g["target_kind"], g["target"], authority):
            allow(g["target_kind"], g["target"], authority, json.loads(g["scopes"]), source)
    for c in contributions(conn, principal_id):
        for (kind, target), (authority, scopes) in sorted(c.allows.items()):
            authority = _normalized(kind, target, authority)[2]
            if live(kind, target, authority):
                allow(kind, target, authority, scopes, c.source)
            else:
                s.stale.append({"kind": kind, "target": _show(kind, target), "source": c.source,
                                "authority": dict(zip(_AUTHORITY, authority))})
        for kind, target in c.denies:
            deny(kind, target, c.source)
        for namespace, devices in c.devices.items():
            s.devices[namespace] = s.devices[namespace] & devices if namespace in s.devices else devices
            s.device_sources.setdefault(namespace, {})[c.source] = devices
    s.stale.sort(key=lambda e: (e["source"], e["kind"], e["target"]))
    s.unapplied = _unapplied(conn, s.devices)
    return s


def _item(change: str, kind: str, target: str, authority: tuple | None = None, **extra) -> dict:
    out = {"change": change, "kind": kind, "target": _show(kind, target)}
    if authority is not None:
        out["authority"] = dict(zip(_AUTHORITY, authority))
    out.update(extra)
    return out


def compare(before: AuthoritySet, after: AuthoritySet) -> tuple[list[dict], list[dict]]:
    """``(additions, restrictions)``: what a change gives and what it takes away."""
    additions, restrictions = [], []
    for key in sorted(set(after.allows) | set(before.allows), key=repr):
        kind, target, authority = key
        old, new = before.allows.get(key), after.allows.get(key)
        if old is None and new is not None:
            additions.append(_item("allow", kind, target, authority, scopes=sorted(new),
                                   sources=sorted(after.sources[key])))
        elif new is None and old is not None:
            restrictions.append(_item("allow_removed", kind, target, authority, scopes=sorted(old)))
        elif old is not None and new is not None:
            if new - old:
                additions.append(_item("scopes", kind, target, authority, scopes=sorted(new - old)))
            if old - new:
                restrictions.append(_item("scopes_removed", kind, target, authority, scopes=sorted(old - new)))
    for kind, target in sorted(set(before.denies) - set(after.denies)):
        additions.append(_item("deny_removed", kind, target))
    for kind, target in sorted(set(after.denies) - set(before.denies)):
        restrictions.append(_item("deny", kind, target, sources=sorted(after.denies[(kind, target)])))
    for namespace in sorted(set(before.devices) | set(after.devices)):
        old, new = before.devices.get(namespace), after.devices.get(namespace)
        if old == new:
            continue
        shown = None if new is None else sorted(new)
        if old is not None and (new is None or new - old):
            additions.append({"change": "devices", "namespace": namespace, "devices": shown})
        if new is not None and (old is None or old - new):
            restrictions.append({"change": "devices", "namespace": namespace, "devices": shown})
    return additions, restrictions


def conflicts(s: AuthoritySet) -> list[dict]:
    """Allows an explicit deny overrides (deny wins), and device limits that disagree or that
    limit nothing (a mistyped namespace would otherwise look like a limit in force)."""
    out = []
    for key in sorted(s.allows, key=repr):
        kind, target, _ = key
        namespace = _namespace_of(kind, target)
        blockers = set(s.denies.get(("upstream", namespace), ()))
        if kind == "capability":
            blockers |= s.denies.get(("capability", target), set())
        if kind == "agent":
            for (k, t), sources in s.denies.items():
                if k == "capability" and t.startswith(f"a2a:{namespace}/"):
                    blockers |= sources
        if blockers:
            out.append({"conflict": "explicit_deny", "kind": kind, "target": _show(kind, target),
                        "allowed_by": sorted(s.sources[key]), "denied_by": sorted(blockers)})
    for namespace in sorted(s.device_sources):
        by = s.device_sources[namespace]
        if len(set(by.values())) > 1:
            out.append({"conflict": "device_limits_differ", "namespace": namespace,
                        "devices": sorted(s.devices[namespace]), "limited_by": sorted(by)})
        if not s.devices[namespace]:
            out.append({"conflict": "no_device_permitted", "namespace": namespace, "limited_by": sorted(by)})
        if namespace in s.unapplied:
            out.append({"conflict": "device_limit_not_applied", "namespace": namespace, "limited_by": sorted(by)})
    return out


def _delegation_state(conn, principal_id: str, upstream) -> str:
    """Whether a call would also need the principal's own delegation or credential, and
    whether one is linked for the upstream's current revision. Read only: nothing about it
    is ever copied or created here."""
    if not json.loads(upstream["flags"]).get("requires_delegation"):
        return "not_required"
    for table in ("delegations", "principal_credentials"):
        row = conn.execute(f"SELECT upstream_revision FROM {table} WHERE principal_id = ? AND upstream_id = ?"
                           " AND state = 'active'", (principal_id, upstream["id"])).fetchone()
        if row is not None and row["upstream_revision"] == upstream["revision"]:
            return "linked"
    return "missing"


def effective(conn, principal_id: str, s: AuthoritySet) -> dict:
    """What the evaluator's local checks decide for each capability and agent the principal
    holds an allow for, and what a call also needs (its delegation). Not part of a review:
    it depends on state (an upstream enabled, say) that a plan does not change."""
    from .policy import Evaluator           # the one evaluator; uncached, so a preview never touches its cache
    revision = conn.execute("SELECT revision FROM policy_state WHERE id = 1").fetchone()[0]
    capabilities, seen = [], set()
    for kind, target, _ in sorted(s.allows, key=repr):
        if kind == "upstream" or (kind, target) in seen:
            continue
        seen.add((kind, target))
        namespace = _namespace_of(kind, target)
        upstream = Evaluator._upstream(conn, namespace)
        if kind == "agent":
            decision, _ = Evaluator._evaluate_agent(conn, principal_id, namespace, revision)
        else:
            decision, _ = Evaluator._evaluate_local(conn, principal_id, target, namespace, upstream, revision)
        capabilities.append({"capability": _show(kind, target), "allowed": decision.allowed,
                             "reason": decision.reason,
                             "delegation": _delegation_state(conn, principal_id, upstream) if upstream else None})
    return {"capabilities": capabilities,
            "denied": sorted(_show(k, t) for k, t in s.denies),
            "devices": {ns: sorted(d) for ns, d in sorted(s.devices.items())}}


def summary(conn, principal_id: str, s: AuthoritySet) -> dict:
    """A principal's permissions with their sources (``GET /clients/{client}/permissions``)."""
    return {"allows": [_item("allow", k, t, a, scopes=sorted(s.allows[(k, t, a)]), sources=sorted(s.sources[(k, t, a)]))
                       for k, t, a in sorted(s.allows, key=repr)],
            "denies": [{"target": _show(k, t), "kind": k, "sources": sorted(v)} for (k, t), v in sorted(s.denies.items())],
            "devices": {ns: {"devices": sorted(d), "limited_by": sorted(s.device_sources.get(ns, {}))}
                        for ns, d in sorted(s.devices.items())},
            "conflicts": conflicts(s), "stale": s.stale, "effective": effective(conn, principal_id, s)}


# -- the planner ---------------------------------------------------------------------------------------------

def _review(material: Any) -> str:
    return hashlib.sha256(canonical_json(material).encode()).hexdigest()[:32]


def _plan(conn, registry: Registry, changes: list[dict], before: dict[str, AuthoritySet],
          extra: dict | None = None) -> dict:
    principals, expands = {}, False
    for principal_id in sorted(before):
        after = authority_set(conn, registry, principal_id)
        additions, restrictions = compare(before[principal_id], after)
        expands = expands or bool(additions)
        principals[principal_id] = {"additions": additions, "restrictions": restrictions,
                                    "conflicts": conflicts(after), "stale": after.stale, "_after": after}
    reviewed = {p: {k: v for k, v in e.items() if not k.startswith("_")} for p, e in principals.items()}
    plan = {"changes": changes, **(extra or {}), "principals": reviewed, "expands": expands}
    plan["review"] = _review(plan)
    for principal_id, entry in principals.items():
        reviewed[principal_id]["effective"] = effective(conn, principal_id, entry["_after"])
    return plan


def _bump(conn) -> int:
    return Registry._bump(conn)


def _added_namespace(item: dict) -> str | None:
    """The namespace an addition is on (None for a device limit, which no catalogue backs)."""
    if "namespace" in item:
        return None
    target = item["target"]
    agent = parse_agent_id(target)
    if agent is not None:
        return agent
    return target if item["kind"] == "upstream" else parse_capability(target)[1]


class Profiles:
    """Mission profiles, assignments, restrictions and mirroring for one registry.

    Every change runs in one store transaction (nesting inside a caller's, as the
    management API's authorized changes do), bumps the policy revision so no cached
    decision outlives it, and writes its audit events in the same transaction."""

    def __init__(self, registry: Registry):
        self.registry, self.store, self.audit = registry, registry.store, registry.audit

    # -- reading ---------------------------------------------------------------------------------------------

    @staticmethod
    def _row(conn, name: Any):
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise ProfileNotFound("no such profile")
        row = conn.execute("SELECT * FROM mission_profiles WHERE name = ?", (name,)).fetchone()
        if row is None:
            raise ProfileNotFound("no such profile")
        return row

    def listing(self) -> list[dict]:
        with self.store.snapshot() as conn:
            return [{"name": r["name"], "state": r["state"], "current_version": r["current_version"],
                     "description": _version(conn, r["id"], r["current_version"]).description,
                     "assignments": r["assigned"], "created_at": r["created_at"], "updated_at": r["updated_at"]}
                    for r in conn.execute(
                        "SELECT p.*, (SELECT COUNT(*) FROM mission_profile_assignments a WHERE a.profile_id = p.id"
                        " AND a.state = 'active') AS assigned FROM mission_profiles p ORDER BY p.name").fetchall()]

    def _shown(self, conn, definition: Definition) -> dict:
        out = definition.canonical()
        for entry in out["allow"]:
            try:
                authority = self.registry.binding_for(entry["kind"], entry["target"]).authority()
            except RegistryError:
                authority = None
            entry["current"] = authority == _normalized(entry["kind"], entry["target"],
                                                        tuple(entry["authority"][k] for k in _AUTHORITY))[2]
            if entry["kind"] == "agent":
                entry["target"] = agent_id(entry["target"])
        return out

    def get(self, name: str) -> dict:
        with self.store.snapshot() as conn:
            row = self._row(conn, name)
            source = None
            if row["duplicated_from"]:
                profile_id, _, version = row["duplicated_from"].partition("@")
                found = conn.execute("SELECT name FROM mission_profiles WHERE id = ?", (profile_id,)).fetchone()
                source = {"profile": found["name"] if found else None, "version": int(version)}
            return {"name": row["name"], "state": row["state"], "current_version": row["current_version"],
                    "duplicated_from": source, "created_by": row["created_by"], "created_at": row["created_at"],
                    "updated_at": row["updated_at"],
                    "definition": self._shown(conn, _version(conn, row["id"], row["current_version"])),
                    "device_limits_not_applied": _unapplied(
                        conn, _version(conn, row["id"], row["current_version"]).devices),
                    "versions": [{"version": v["version"], "digest": v["digest"], "created_by": v["created_by"],
                                  "created_at": v["created_at"]} for v in conn.execute(
                        "SELECT version, digest, created_by, created_at FROM mission_profile_versions"
                        " WHERE profile_id = ? ORDER BY version", (row["id"],))],
                    "assignments": [{"client": a["principal_id"], "approved_version": a["approved_version"],
                                     "behind": a["approved_version"] != row["current_version"],
                                     "restrictions": _cached(a["restrictions"],
                                                             parse_assignment_restrictions).canonical(),
                                     "assigned_by": a["assigned_by"], "created_at": a["created_at"]}
                                    for a in conn.execute(
                                        "SELECT * FROM mission_profile_assignments WHERE profile_id = ?"
                                        " AND state = 'active' ORDER BY principal_id", (row["id"],))]}

    def version(self, name: str, version: int) -> dict:
        with self.store.snapshot() as conn:
            row = self._row(conn, name)
            if not _int(version) or not 1 <= version <= row["current_version"]:
                raise ProfileNotFound("no such profile version")
            stored = conn.execute("SELECT digest, created_by, created_at FROM mission_profile_versions"
                                  " WHERE profile_id = ? AND version = ?", (row["id"], version)).fetchone()
            return {"name": row["name"], "version": version, "digest": stored["digest"],
                    "created_by": stored["created_by"], "created_at": stored["created_at"],
                    "definition": self._shown(conn, _version(conn, row["id"], version))}

    def permissions(self, principal_id: str) -> dict:
        with self.store.snapshot() as conn:
            self._principal(conn, principal_id)
            row = conn.execute("SELECT restrictions FROM principal_restrictions WHERE principal_id = ?",
                               (principal_id,)).fetchone()
            own = _cached(row["restrictions"], parse_principal_restrictions).canonical() if row else None
            return {"client": principal_id, "restrictions": own,
                    **summary(conn, principal_id, authority_set(conn, self.registry, principal_id))}

    def template(self, principal_id: str, namespace: str, profile: str | None = None) -> dict:
        """The ContextBridge delegation request a principal's profiles suggest for one
        namespace: their templates' scopes and devices (of one profile, or of all the
        principal holds), limited to the devices the principal may name there. Only a
        request: the delegation is approved, or not, in ContextBridge's own consent."""
        if not isinstance(namespace, str) or not NAMESPACE.fullmatch(namespace):
            raise ProfileError("namespace must be a namespace")
        with self.store.snapshot() as conn:
            self._principal(conn, principal_id)
            scopes, devices, used = set(), set(), []
            query = ("SELECT a.approved_version, p.id, p.name FROM mission_profile_assignments a"
                     " JOIN mission_profiles p ON p.id = a.profile_id WHERE a.principal_id = ? AND a.state = 'active'"
                     " AND p.state = 'active'")
            params: tuple = (principal_id,)
            if profile is not None:
                self._row(conn, profile)
                query += " AND p.name = ?"
                params += (profile,)
            rows = conn.execute(query + " ORDER BY p.name", params).fetchall()
            if profile is not None and not rows:
                raise ProfileConflict("the profile is not assigned to this client")
            for r in rows:
                template = _version(conn, r["id"], r["approved_version"]).templates.get(namespace)
                if template is not None:
                    scopes.update(template["scopes"])
                    devices.update(template["devices"])
                    used.append(r["name"])
            limit = device_limit(conn, principal_id, namespace)
            return {"client": principal_id, "namespace": namespace, "profiles": used, "scopes": sorted(scopes),
                    "devices": sorted(devices if limit is None else devices & limit),
                    "device_limit": None if limit is None else sorted(limit)}

    @staticmethod
    def _principal(conn, principal_id: Any) -> None:
        if not isinstance(principal_id, str) or not PRINCIPAL_ID.fullmatch(principal_id) or conn.execute(
                "SELECT 1 FROM principals WHERE id = ?", (principal_id,)).fetchone() is None:
            raise ProfileNotFound("no such client")

    # -- profiles --------------------------------------------------------------------------------------------

    def _check_current(self, definition: Definition) -> None:
        """Every allow binds the authority current now (the administrator reviewed it)."""
        for (kind, target), (authority, _) in definition.allows.items():
            try:
                current = self.registry.binding_for(kind, target).authority()
            except RegistryError as exc:
                raise ProfileConflict("an allow names a capability that is not in a current catalogue") from exc
            if current != _normalized(kind, target, authority)[2]:
                raise ProfileConflict("an allow's authority is not current; read it again and review it")

    @staticmethod
    def _namespaces(definition: Definition) -> set[str]:
        return {_namespace_of(k, t) for k, t in definition.allows}

    def _add_version(self, conn, profile_id: str, version: int, text: str, by: str | None) -> str:
        digest = hashlib.sha256(text.encode()).hexdigest()
        conn.execute("INSERT INTO mission_profile_versions (profile_id, version, definition, digest, created_by,"
                     " created_at) VALUES (?,?,?,?,?,?)", (profile_id, version, text, digest, by, now()))
        return digest

    def create(self, name: str, body: Any, *, by: str | None = None,
               check: Callable[[Any, set[str]], None] | None = None) -> dict:
        """A new profile at version 1. Assigned to no one, so it gives no one anything."""
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise ProfileError("profile name must match [a-z][a-z0-9-]{0,63}")
        definition = parse_definition(body)
        with self.store.transaction() as conn:
            if check is not None:
                check(conn, self._namespaces(definition))
            self._check_current(definition)
            if conn.execute("SELECT 1 FROM mission_profiles WHERE name = ?", (name,)).fetchone():
                raise ProfileConflict("a profile with that name exists (names of retired profiles are not reused)")
            profile_id, stamp = uuid.uuid4().hex, now()
            conn.execute("INSERT INTO mission_profiles (id, name, state, current_version, created_by, created_at,"
                         " updated_at) VALUES (?,?, 'active', 1, ?,?,?)", (profile_id, name, by, stamp, stamp))
            digest = self._add_version(conn, profile_id, 1, canonical_json(definition.canonical()), by)
            revision = _bump(conn)
            self.audit.write(conn, "profile.created", policy_revision=revision, profile=name, version=1,
                             admin_id=by, count=len(definition.allows))
            unapplied = _unapplied(conn, definition.devices)
        return {"name": name, "version": 1, "digest": digest, "device_limits_not_applied": unapplied}

    def _impact(self, conn, profile_id: str, change: Callable[[], None]) -> dict:
        """Apply ``change`` and report what it did to every principal assigned the profile.
        Refuses (rolling back) if it would give any of them anything: edits and retirement
        can only restrict."""
        assigned = [r["principal_id"] for r in conn.execute(
            "SELECT principal_id FROM mission_profile_assignments WHERE profile_id = ? AND state = 'active'"
            " ORDER BY principal_id", (profile_id,))]
        before = {p: authority_set(conn, self.registry, p) for p in assigned}
        change()
        out = {}
        for p in assigned:
            after = authority_set(conn, self.registry, p)
            additions, restrictions = compare(before[p], after)
            if additions:       # never: assignments are pinned to their approved version
                raise ProfileConflict("refused: this change would expand an assigned client's permissions")
            out[p] = {"restrictions": restrictions, "stale": after.stale}
        return out

    def update(self, name: str, body: Any, *, expected_version: int | None = None, by: str | None = None,
               check: Callable[[Any, set[str]], None] | None = None, preview: bool = False) -> dict:
        """A new version, which becomes the profile's current version. Its restrictions reach
        every assigned principal at once; its additions reach none until approved for each."""
        definition = parse_definition(body)
        text = canonical_json(definition.canonical())
        try:
            with self.store.transaction() as conn:
                row = self._row(conn, name)
                if row["state"] != "active":
                    raise ProfileConflict("the profile is retired")
                if expected_version is not None and expected_version != row["current_version"]:
                    raise ProfileConflict("the profile changed; read it again")
                if check is not None:
                    check(conn, self._namespaces(definition))
                self._check_current(definition)
                version = row["current_version"] + 1
                digest = None

                def change():
                    nonlocal digest
                    digest = self._add_version(conn, row["id"], version, text, by)
                    conn.execute("UPDATE mission_profiles SET current_version = ?, updated_at = ? WHERE id = ?",
                                 (version, now(), row["id"]))
                impact = self._impact(conn, row["id"], change)
                result = {"name": name, "version": version, "digest": digest, "principals": impact,
                          "device_limits_not_applied": _unapplied(conn, definition.devices)}
                if preview:
                    raise _Preview(result)
                revision = _bump(conn)
                self.audit.write(conn, "profile.versioned", policy_revision=revision, profile=name,
                                 version=version, admin_id=by, count=len(impact))
        except _Preview as done:
            return {**done.plan, "preview": True}
        return result

    def duplicate(self, name: str, new_name: str, *, version: int | None = None, by: str | None = None) -> dict:
        """A new profile whose version 1 is a copy of one version of another (retired ones
        included). It is assigned to no one; allows bound to authority that is no longer
        current stay stale in the copy, as they were."""
        if not isinstance(new_name, str) or not NAME.fullmatch(new_name):
            raise ProfileError("profile name must match [a-z][a-z0-9-]{0,63}")
        with self.store.transaction() as conn:
            row = self._row(conn, name)
            version = row["current_version"] if version is None else version
            if not _int(version) or not 1 <= version <= row["current_version"]:
                raise ProfileNotFound("no such profile version")
            if conn.execute("SELECT 1 FROM mission_profiles WHERE name = ?", (new_name,)).fetchone():
                raise ProfileConflict("a profile with that name exists (names of retired profiles are not reused)")
            source = conn.execute("SELECT definition FROM mission_profile_versions WHERE profile_id = ?"
                                  " AND version = ?", (row["id"], version)).fetchone()
            _version(conn, row["id"], version)                        # its digest is checked
            profile_id, stamp = uuid.uuid4().hex, now()
            conn.execute("INSERT INTO mission_profiles (id, name, state, current_version, duplicated_from,"
                         " created_by, created_at, updated_at) VALUES (?,?, 'active', 1, ?,?,?,?)",
                         (profile_id, new_name, f"{row['id']}@{version}", by, stamp, stamp))
            digest = self._add_version(conn, profile_id, 1, source["definition"], by)
            revision = _bump(conn)
            self.audit.write(conn, "profile.duplicated", policy_revision=revision, profile=new_name,
                             from_profile=name, version=version, admin_id=by)
        return {"name": new_name, "version": 1, "digest": digest, "duplicated_from": {"profile": name,
                                                                                     "version": version}}

    def retire(self, name: str, *, by: str | None = None) -> dict:
        """Retire for good: the profile's allows stop applying at once for everyone assigned
        it. Its denies and device limits stay until each assignment is removed (removing
        them is an expansion, reviewed like any other)."""
        with self.store.transaction() as conn:
            row = self._row(conn, name)
            if row["state"] != "active":
                raise ProfileConflict("the profile is retired")
            impact = self._impact(conn, row["id"], lambda: conn.execute(
                "UPDATE mission_profiles SET state = 'retired', updated_at = ? WHERE id = ?", (now(), row["id"])))
            revision = _bump(conn)
            self.audit.write(conn, "profile.retired", policy_revision=revision, profile=name, admin_id=by,
                             count=len(impact))
        return {"name": name, "state": "retired", "principals": impact}

    # -- assignments and restrictions ---------------------------------------------------------------------

    def _resolve(self, conn, changes: Any) -> list[dict]:
        """Validate the requested changes against the state inside the transaction and
        resolve them to exactly what will be applied (versions and their digests)."""
        if not isinstance(changes, list) or not 1 <= len(changes) <= MAX_CHANGES:
            raise ProfileError("changes must be a list of 1 to 64 changes")
        resolved, touched = [], set()
        for change in changes:
            if not isinstance(change, dict) or change.get("op") not in ("assign", "upgrade", "unassign", "restrict"):
                raise ProfileError("each change is an object whose op is assign, upgrade, unassign or restrict")
            op = change["op"]
            allowed = {"assign": {"op", "profile", "client", "version", "restrictions"},
                       "upgrade": {"op", "profile", "client"}, "unassign": {"op", "profile", "client"},
                       "restrict": {"op", "client", "restrictions"}}[op]
            if set(change) - allowed or "client" not in change or (op != "restrict" and "profile" not in change):
                raise ProfileError("unknown or missing fields in a change")
            principal_id = change["client"]
            key = ("restrict", principal_id) if op == "restrict" else ("assignment", change["profile"], principal_id)
            if not isinstance(principal_id, str) or not isinstance(change.get("profile", ""), str):
                raise ProfileError("unknown or missing fields in a change")
            if key in touched:
                raise ProfileError("a change names the same assignment or client restrictions twice")
            touched.add(key)
            self._principal(conn, principal_id)
            if op == "restrict":
                restrictions = parse_principal_restrictions(change.get("restrictions"))
                out = {"op": op, "client": principal_id, "restrictions": restrictions.canonical()}
            else:
                row = self._row(conn, change["profile"])
                active = conn.execute("SELECT * FROM mission_profile_assignments WHERE profile_id = ?"
                                      " AND principal_id = ? AND state = 'active'", (row["id"], principal_id)).fetchone()
                if op == "unassign":
                    if active is None:
                        raise ProfileNotFound("the profile is not assigned to this client")
                    out = {"op": op, "profile": row["name"], "client": principal_id}
                else:
                    if row["state"] != "active":
                        raise ProfileConflict("the profile is retired")
                    if op == "upgrade":
                        if active is None:
                            raise ProfileNotFound("the profile is not assigned to this client")
                        version = row["current_version"]
                        restrictions = _cached(active["restrictions"], parse_assignment_restrictions)
                    else:
                        version = change.get("version", row["current_version"])
                        if not _int(version) or not 1 <= version <= row["current_version"]:
                            raise ProfileNotFound("no such profile version")
                        restrictions = parse_assignment_restrictions(change.get("restrictions"))
                    digests = dict(conn.execute("SELECT version, digest FROM mission_profile_versions WHERE"
                                                " profile_id = ? AND version IN (?, ?)",
                                                (row["id"], version, row["current_version"])).fetchall())
                    out = {"op": "assign", "profile": row["name"], "client": principal_id, "version": version,
                           "digest": digests[version], "current_version": row["current_version"],
                           "current_digest": digests[row["current_version"]],
                           "restrictions": restrictions.canonical()}
                    if op == "upgrade":
                        out["upgrade"] = True
            resolved.append(out)
        return resolved

    def _apply_one(self, conn, change: dict, by: str | None) -> None:
        principal_id = change["client"]
        if change["op"] == "restrict":
            restrictions = parse_principal_restrictions(change["restrictions"])
            if restrictions.empty():
                conn.execute("DELETE FROM principal_restrictions WHERE principal_id = ?", (principal_id,))
            else:
                conn.execute("INSERT INTO principal_restrictions (principal_id, restrictions, updated_by, updated_at)"
                             " VALUES (?,?,?,?) ON CONFLICT(principal_id) DO UPDATE SET restrictions ="
                             " excluded.restrictions, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
                             (principal_id, canonical_json(restrictions.canonical()), by, now()))
            revision = _bump(conn)
            self.audit.write(conn, "principal.restricted", principal_id=principal_id, policy_revision=revision,
                             admin_id=by, count=len(restrictions.deny))
            return
        row = self._row(conn, change["profile"])
        active = conn.execute("SELECT id FROM mission_profile_assignments WHERE profile_id = ? AND principal_id = ?"
                              " AND state = 'active'", (row["id"], principal_id)).fetchone()
        if active is not None:
            reason = "administrator" if change["op"] == "unassign" else "replaced"
            conn.execute("UPDATE mission_profile_assignments SET state = 'revoked', reason = ?, updated_at = ?"
                         " WHERE id = ?", (reason, now(), active["id"]))
            revision = _bump(conn)
            self.audit.write(conn, "profile.unassigned", principal_id=principal_id, policy_revision=revision,
                             profile=row["name"], assignment=active["id"], reason=reason, admin_id=by)
        if change["op"] == "assign":
            self._assign(conn, row, principal_id, change["version"], change["restrictions"], by)

    def _assign(self, conn, row, principal_id: str, version: int, restrictions: dict, by: str | None) -> str:
        assignment, stamp = uuid.uuid4().hex, now()
        conn.execute("INSERT INTO mission_profile_assignments (id, profile_id, principal_id, approved_version,"
                     " restrictions, state, assigned_by, created_at, updated_at) VALUES (?,?,?,?,?, 'active', ?,?,?)",
                     (assignment, row["id"], principal_id, version, canonical_json(restrictions), by, stamp, stamp))
        revision = _bump(conn)
        self.audit.write(conn, "profile.assigned", principal_id=principal_id, policy_revision=revision,
                         profile=row["name"], version=version, assignment=assignment, admin_id=by)
        return assignment

    def _decide(self, conn, plan: dict, review: Any, may_expand: Callable[[], bool] | None,
                fresh: Callable[[set[str]], None] | None = None) -> None:
        """An expansion commits only with the review token of this exact plan, and only for
        an administrator allowed to approve. Restrictions need neither. ``fresh`` is given
        the namespaces the plan adds anything on (the management API refuses an expansion
        on a catalogue whose last discovery failed, as it refuses a grant)."""
        if not plan["expands"]:
            return
        if fresh is not None:
            fresh({_added_namespace(a) for entry in plan["principals"].values() for a in entry["additions"]}
                  - {None})
        if review is None:
            raise ReviewRequired("this change expands permissions; preview it and apply it with its review token")
        if not isinstance(review, str) or review != plan["review"]:
            raise ReviewRequired("the change differs from the plan that was reviewed; preview it again")
        if may_expand is not None and not may_expand():
            raise ProfileConflict("expanding permissions needs the approve permission")

    def apply(self, changes: Any, *, review: Any = None, by: str | None = None, preview: bool = False,
              check: Callable[[Any], None] | None = None, may_expand: Callable[[], bool] | None = None,
              fresh: Callable[[set[str]], None] | None = None) -> dict:
        """Plan the changes and, unless previewing, apply them atomically: all of them or none."""
        try:
            with self.store.transaction() as conn:
                if check is not None:
                    check(conn)
                resolved = self._resolve(conn, changes)
                before = {p: authority_set(conn, self.registry, p) for p in sorted({c["client"] for c in resolved})}
                for change in resolved:
                    self._apply_one(conn, change, by)
                plan = _plan(conn, self.registry, resolved, before)
                if preview:
                    raise _Preview(plan)
                self._decide(conn, plan, review, may_expand, fresh)
                self.audit.write(conn, "permissions.applied", policy_revision=_bump(conn), review=plan["review"],
                                 count=len(resolved), expands=plan["expands"], admin_id=by)
        except _Preview as done:
            return {**done.plan, "preview": True}
        return {**plan, "preview": False}

    def preview(self, changes: Any) -> dict:
        return self.apply(changes, preview=True)

    # -- mirroring ------------------------------------------------------------------------------------------

    def mirror(self, source: Any, target: Any, *, grants: bool = True, profiles: bool = True,
               restrictions: bool = False, namespaces: Any = None, capabilities: Any = None, review: Any = None,
               by: str | None = None, preview: bool = False, check: Callable[[Any], None] | None = None,
               may_expand: Callable[[], bool] | None = None, fresh: Callable[[set[str]], None] | None = None) -> dict:
        """Mirror the source principal's selected active permissions onto the target: its
        own grants bound to current authority, its profile assignments (at the version and
        with the restrictions approved for it) and, with ``restrictions``, its explicit
        denies and device limits. Additive: nothing the target holds is removed, and the
        target's own denies still win. Never touches credentials, OAuth grants or tokens,
        delegations or identities. Planned and applied like any change, atomically."""
        for flag in (grants, profiles, restrictions):
            if not isinstance(flag, bool):
                raise ProfileError("grants, profiles and restrictions must be true or false")
        if namespaces is not None and (not isinstance(namespaces, list) or len(namespaces) > MAX_TARGETS or not all(
                isinstance(n, str) and NAMESPACE.fullmatch(n) for n in namespaces)):
            raise ProfileError("namespaces must be a list of namespaces, or null")
        selected = None
        if capabilities is not None:
            if not isinstance(capabilities, list) or len(capabilities) > MAX_TARGETS:
                raise ProfileError("capabilities must be a list of capability or agent IDs, or null")
            selected = set()
            for c in capabilities:
                kind, target_ = _target(c, agents=True)
                if kind == "upstream":
                    raise ProfileError("capabilities must be a list of capability or agent IDs, or null")
                selected.add((kind, target_))
        if source == target:
            raise ProfileError("the source and the target must be different clients")
        wanted_ns = None if namespaces is None else frozenset(namespaces)
        options = {"source": source, "target": target, "grants": grants, "profiles": profiles,
                   "restrictions": restrictions, "namespaces": None if wanted_ns is None else sorted(wanted_ns),
                   "capabilities": None if selected is None else sorted(_show(k, t) for k, t in selected)}

        def in_scope(kind: str, target_: str) -> bool:
            namespace = _namespace_of(kind, target_)
            if wanted_ns is not None and namespace not in wanted_ns:
                return False
            if selected is None:
                return True
            if kind == "upstream":
                return any(_namespace_of(k, t) == namespace for k, t in selected)
            return (kind, target_) in selected

        try:
            with self.store.transaction() as conn:
                if check is not None:
                    check(conn)
                self._principal(conn, source)
                self._principal(conn, target)
                before = {target: authority_set(conn, self.registry, target)}
                mirrored, skipped = [], []
                if grants:
                    self._mirror_grants(conn, source, target, before[target], in_scope, selected, mirrored, skipped)
                if restrictions:
                    self._mirror_restrictions(conn, source, target, wanted_ns, mirrored, by)
                if profiles:
                    self._mirror_profiles(conn, source, target, wanted_ns, mirrored, skipped, by)
                plan = _plan(conn, self.registry, [], before,
                             {"mirror": options, "mirrored": mirrored, "skipped": skipped})
                if preview:
                    raise _Preview(plan)
                self._decide(conn, plan, review, may_expand, fresh)
                self.audit.write(conn, "mirror.applied", principal_id=target, policy_revision=_bump(conn),
                                 mirrored_from=source, review=plan["review"], count=len(mirrored), expands=plan["expands"],
                                 admin_id=by)
        except _Preview as done:
            return {**done.plan, "preview": True}
        return {**plan, "preview": False}

    def _mirror_grants(self, conn, source, target, held: AuthoritySet, in_scope, selected, mirrored, skipped) -> None:
        found = set()
        rows = conn.execute("SELECT * FROM grants WHERE subject_kind = 'principal' AND subject_id = ?"
                            " AND effect = 'allow' AND state = 'active' ORDER BY id", (source,)).fetchall()
        # With a selection, upstream access comes along only for a selected capability or
        # agent the source actually holds.
        needed = {_namespace_of(g["target_kind"], g["target"]) for g in rows
                  if g["target_kind"] != "upstream" and in_scope(g["target_kind"], g["target"])}
        for g in rows:
            kind, target_ = g["target_kind"], g["target"]
            if not in_scope(kind, target_) or (selected is not None and kind == "upstream" and target_ not in needed):
                continue
            found.add((kind, target_))
            authority = _normalized(kind, target_, (g["upstream_id"], g["upstream_revision"],
                                                    g["capability_revision"], g["capability_activation"]))[2]
            shown = {"kind": kind, "target": _show(kind, target_)}
            try:
                binding = self.registry.binding_for(kind, target_)
            except RegistryError:
                binding = None
            if binding is None or binding.authority() != authority:
                skipped.append({**shown, "reason": "not_current"})
                continue
            namespace = _namespace_of(kind, target_)
            denied = ("upstream", namespace) in held.denies \
                or (kind == "capability" and ("capability", target_) in held.denies) \
                or (kind == "agent" and any(k == "capability" and t.startswith(f"a2a:{namespace}/")
                                            for k, t in held.denies))
            if denied:                                      # the target's own deny wins: nothing is mirrored
                skipped.append({**shown, "reason": "denied_for_target"})
                continue
            latest = conn.execute("SELECT state FROM grants WHERE subject_kind = 'principal' AND subject_id = ?"
                                  " AND effect = 'allow' AND target_kind = ? AND target = ? ORDER BY id DESC LIMIT 1",
                                  (target, kind, target_)).fetchone()
            if latest is not None and latest["state"] == "active":
                continue                                    # held already: unchanged
            if latest is not None and latest["state"] == "suspended":
                skipped.append({**shown, "reason": "suspended_for_target"})       # review it through /pending
                continue
            scopes = json.loads(g["scopes"])
            self.registry.grant("principal", target, "allow", kind, target_, scopes, expect=binding)
            mirrored.append({"mirror": "grant", **shown, "authority": dict(zip(_AUTHORITY, authority)),
                             "scopes": sorted(scopes)})
        for kind, target_ in sorted(selected or ()):
            if (kind, target_) not in found and in_scope(kind, target_):
                skipped.append({"kind": kind, "target": _show(kind, target_), "reason": "not_held_by_source"})

    def _mirror_restrictions(self, conn, source, target, wanted_ns, mirrored, by) -> None:
        def scoped(kind, target_):
            return wanted_ns is None or _namespace_of(kind, target_) in wanted_ns

        existing = {(g["target_kind"], g["target"]) for g in conn.execute(
            "SELECT target_kind, target FROM grants WHERE subject_kind = 'principal' AND subject_id = ?"
            " AND effect = 'deny' AND state = 'active'", (target,))}
        for g in conn.execute("SELECT target_kind, target FROM grants WHERE subject_kind = 'principal'"
                              " AND subject_id = ? AND effect = 'deny' AND state = 'active' ORDER BY id",
                              (source,)).fetchall():
            if scoped(g["target_kind"], g["target"]) and (g["target_kind"], g["target"]) not in existing:
                self.registry.grant("principal", target, "deny", g["target_kind"], g["target"])
                existing.add((g["target_kind"], g["target"]))
                mirrored.append({"mirror": "deny", "kind": g["target_kind"], "target": _show(g["target_kind"],
                                                                                            g["target"])})
        row = conn.execute("SELECT restrictions FROM principal_restrictions WHERE principal_id = ?",
                           (source,)).fetchone()
        if row is None:
            return
        theirs = parse_principal_restrictions(json.loads(row["restrictions"]))
        mine_row = conn.execute("SELECT restrictions FROM principal_restrictions WHERE principal_id = ?",
                                (target,)).fetchone()
        mine = parse_principal_restrictions(json.loads(mine_row["restrictions"])) if mine_row else \
            PrincipalRestrictions()
        deny = mine.deny | {d for d in theirs.deny if scoped(*d)}
        devices = _intersect(mine.devices, {ns: d for ns, d in theirs.devices.items()
                                            if wanted_ns is None or ns in wanted_ns})
        merged = PrincipalRestrictions(frozenset(deny), devices)
        if merged != mine:
            self._apply_one(conn, {"op": "restrict", "client": target, "restrictions": merged.canonical()}, by)
            mirrored.append({"mirror": "restrictions", "restrictions": merged.canonical()})

    def _mirror_profiles(self, conn, source, target, wanted_ns, mirrored, skipped, by) -> None:
        for a in conn.execute("SELECT a.*, p.name, p.state AS profile_state FROM mission_profile_assignments a"
                              " JOIN mission_profiles p ON p.id = a.profile_id WHERE a.principal_id = ?"
                              " AND a.state = 'active' ORDER BY p.name", (source,)).fetchall():
            if a["profile_state"] != "active":
                skipped.append({"profile": a["name"], "reason": "profile_retired"})
                continue
            theirs = _cached(a["restrictions"], parse_assignment_restrictions)
            if wanted_ns is not None:
                theirs = AssignmentRestrictions(theirs.exclude, wanted_ns if theirs.namespaces is None
                                                else theirs.namespaces & wanted_ns, theirs.devices)
            restrictions = theirs.canonical()
            held = conn.execute("SELECT approved_version, restrictions FROM mission_profile_assignments"
                                " WHERE profile_id = ? AND principal_id = ? AND state = 'active'",
                                (a["profile_id"], target)).fetchone()
            if held is not None:
                if held["approved_version"] != a["approved_version"] or \
                        json.loads(held["restrictions"]) != restrictions:
                    skipped.append({"profile": a["name"], "reason": "assigned_differently_to_target"})
                continue
            row = conn.execute("SELECT * FROM mission_profiles WHERE id = ?", (a["profile_id"],)).fetchone()
            self._assign(conn, row, target, a["approved_version"], restrictions, by)
            mirrored.append({"mirror": "profile", "profile": a["name"], "version": a["approved_version"],
                             "restrictions": restrictions})
