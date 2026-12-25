"""Built-in guardrail policies (5a-1) on the hook interface (invariant 6).

A policy is data, administered like grants: in the configuration file's
``guardrails[]`` or, in registry mode, through the management API. Each becomes one
hook in the dispatcher's fixed stage order, so a policy can only **deny** a call or
**redact** what a caller would see. Nothing in a policy can name a principal,
upstream, destination or credential to use, and a hook verdict cannot widen a grant:
an allow from every policy still needs the grant the evaluator decided on.

Kinds:

- ``rate_limit`` (stage ``rate_limit``): at most ``limit`` calls in a sliding
  ``window_seconds``, counted ``per`` principal, per capability, or per principal and
  capability (the default). Counters are in memory (one authoritative instance).
- ``argument`` (stage ``validate``): constraints on one argument named by an RFC 6901
  pointer: ``deny`` and ``allow`` glob lists (``fnmatch``, case-sensitive unless
  ``case_insensitive``; no regular expressions, so no pattern can be made to backtrack),
  ``max_length``, ``required``. A list of strings is checked element by element; a
  value that is not a string fails any ``allow`` or ``deny`` it is checked against.
- ``redact`` (stage ``post_invoke``): every string in a result, error, stream event,
  task artifact or task status has matches of fixed, bounded **detectors**
  (``private_key``, ``aws_access_key``, ``jwt``, ``bearer``, ``github_token``,
  ``slack_token``) and operator **literals** replaced. A replacement that no longer
  fits the capability's output schema is withheld (mandatory) or skipped (optional).

Targets: ``capabilities`` (exact capability or agent IDs, ``<protocol>:<namespace>/*``
for a whole upstream, or ``*``), and optionally ``principals`` and ``groups`` (a
policy without either applies to everyone). ``mandatory`` defaults to true: a policy
that cannot be evaluated then denies (or, after the call, withholds); an optional
one is skipped and audited by the dispatcher.
"""
from __future__ import annotations

import collections
import fnmatch
import json
import re
import threading
import time
from dataclasses import dataclass
from typing import Any, Iterable

from .audit import now
from .hooks import HookContext, HookVerdict, Stage
from .model import canonical_json

NAME = re.compile(r"[a-z][a-z0-9-]{0,63}")
KINDS = {"rate_limit": Stage.RATE_LIMIT, "argument": Stage.VALIDATE, "redact": Stage.POST_INVOKE}
MAX_POLICIES = 256
MAX_TARGETS = 64
MAX_GLOBS = 32
MAX_GLOB = 256
MAX_LITERALS = 32
MAX_VALUE = 1 << 16             # longest string an argument constraint examines
MAX_KEYS = 10_000                # rate-limit counters kept at once
_TARGET_ID = re.compile(r"[a-z][a-z0-9]{0,15}:[a-z][a-z0-9-]{0,23}(/[^\x00-\x1f\x7f]{1,256})?")
_SUBJECT = re.compile(r"[a-z][a-z0-9-]{0,63}")
_POINTER = re.compile(r"(/([^/~]|~[01]){0,128}){1,16}")
DETECTORS = {
    "private_key": re.compile(r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----[A-Za-z0-9+/=\s]{0,16384}-----END [A-Z ]{0,40}"
                              r"PRIVATE KEY-----"),
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{8,8192}\.[A-Za-z0-9_-]{8,4096}"),
    "bearer": re.compile(r"(?i)\bbearer\s{1,8}[A-Za-z0-9._~+/-]{16,4096}=*"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"),
    "slack_token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,255}"),
}


class GuardrailError(ValueError):
    pass


@dataclass(frozen=True)
class Policy:
    name: str
    kind: str
    capabilities: tuple[str, ...]
    principals: tuple[str, ...]
    groups: tuple[str, ...]
    mandatory: bool
    settings: dict

    @property
    def stage(self) -> Stage:
        return KINDS[self.kind]

    def definition(self) -> str:
        return canonical_json({"name": self.name, "kind": self.kind, "capabilities": list(self.capabilities),
                               "principals": list(self.principals), "groups": list(self.groups),
                               "mandatory": self.mandatory, **self.settings})


def _strings(value: Any, what: str, pattern: re.Pattern | None, limit: int, max_length: int = 256) -> tuple:
    if value is None:
        return ()
    if not isinstance(value, list) or len(value) > limit or not all(isinstance(v, str) for v in value):
        raise GuardrailError(f"{what} must be a list of at most {limit} strings")
    if any(not v or len(v) > max_length or (pattern is not None and not pattern.fullmatch(v)) for v in value):
        raise GuardrailError(f"{what} has an invalid entry")
    return tuple(dict.fromkeys(value))


def _int(value: Any, what: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise GuardrailError(f"{what} must be an integer from {low} to {high}")
    return value


def parse_policy(entry: Any) -> Policy:
    """One policy, strictly validated; raises GuardrailError."""
    if not isinstance(entry, dict):
        raise GuardrailError("a guardrail must be an object")
    name, kind = entry.get("name"), entry.get("kind")
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise GuardrailError("a guardrail name must match [a-z][a-z0-9-]{0,63}")
    if kind not in KINDS:
        raise GuardrailError(f"guardrail {name}: kind must be one of {sorted(KINDS)}")
    common = {"name", "kind", "capabilities", "principals", "groups", "mandatory"}
    own = {"rate_limit": {"limit", "window_seconds", "per"},
           "argument": {"argument", "deny", "allow", "max_length", "required", "case_insensitive"},
           "redact": {"detectors", "literals", "replacement"}}[kind]
    unknown = set(entry) - common - own
    if unknown:
        raise GuardrailError(f"guardrail {name}: unknown fields {sorted(unknown)}")
    capabilities = entry.get("capabilities")
    if capabilities == ["*"]:
        capabilities = ("*",)
    else:
        capabilities = _strings(capabilities, f"guardrail {name}: capabilities", None, MAX_TARGETS, 300)
        if not capabilities or any(c != "*" and not _TARGET_ID.fullmatch(c) for c in capabilities):
            raise GuardrailError(f"guardrail {name}: capabilities must be capability IDs, agent IDs, "
                                 "<protocol>:<namespace>/* or *")
    principals = _strings(entry.get("principals"), f"guardrail {name}: principals", _SUBJECT, MAX_TARGETS)
    groups = _strings(entry.get("groups"), f"guardrail {name}: groups", _SUBJECT, MAX_TARGETS)
    mandatory = entry.get("mandatory", True)
    if not isinstance(mandatory, bool):
        raise GuardrailError(f"guardrail {name}: mandatory must be true or false")
    settings: dict[str, Any] = {}
    if kind == "rate_limit":
        settings["limit"] = _int(entry.get("limit"), f"guardrail {name}: limit", 1, 1_000_000)
        settings["window_seconds"] = _int(entry.get("window_seconds"), f"guardrail {name}: window_seconds", 1, 86400)
        per = entry.get("per", "principal_capability")
        if per not in ("principal", "capability", "principal_capability"):
            raise GuardrailError(f"guardrail {name}: per must be principal, capability or principal_capability")
        settings["per"] = per
    elif kind == "argument":
        pointer = entry.get("argument")
        if not isinstance(pointer, str) or not _POINTER.fullmatch(pointer):
            raise GuardrailError(f"guardrail {name}: argument must be a JSON pointer such as /path")
        settings["argument"] = pointer
        for key in ("deny", "allow"):
            if key in entry:
                settings[key] = list(_strings(entry[key], f"guardrail {name}: {key}", None, MAX_GLOBS, MAX_GLOB))
        if "max_length" in entry:
            settings["max_length"] = _int(entry["max_length"], f"guardrail {name}: max_length", 0, MAX_VALUE)
        for key in ("required", "case_insensitive"):
            if key in entry:
                if not isinstance(entry[key], bool):
                    raise GuardrailError(f"guardrail {name}: {key} must be true or false")
                settings[key] = entry[key]
        if not any(k in settings for k in ("deny", "allow", "max_length", "required")):
            raise GuardrailError(f"guardrail {name}: an argument guardrail needs deny, allow, max_length or required")
    else:
        detectors = list(_strings(entry.get("detectors"), f"guardrail {name}: detectors", None, len(DETECTORS)))
        if any(d not in DETECTORS for d in detectors):
            raise GuardrailError(f"guardrail {name}: detectors must be among {sorted(DETECTORS)}")
        literals = list(_strings(entry.get("literals"), f"guardrail {name}: literals", None, MAX_LITERALS, 1024))
        if any(len(v) < 8 for v in literals):
            raise GuardrailError(f"guardrail {name}: literals must be at least 8 characters")
        if not detectors and not literals:
            raise GuardrailError(f"guardrail {name}: a redact guardrail needs detectors or literals")
        replacement = entry.get("replacement", "[redacted]")
        if not isinstance(replacement, str) or len(replacement) > 64:
            raise GuardrailError(f"guardrail {name}: replacement must be text of at most 64 characters")
        settings.update({"detectors": detectors, "literals": literals, "replacement": replacement})
    return Policy(name, kind, capabilities, principals, groups, mandatory, settings)


def parse_policies(entries: Any) -> list[Policy]:
    if entries is None:
        return []
    if not isinstance(entries, list) or len(entries) > MAX_POLICIES:
        raise GuardrailError(f"guardrails must be a list of at most {MAX_POLICIES} policies")
    policies = [parse_policy(e) for e in entries]
    names = [p.name for p in policies]
    if len(set(names)) != len(names):
        raise GuardrailError("guardrail names must be unique")
    return policies


def from_definition(definition: str) -> Policy:
    return parse_policy(json.loads(definition))


# -- storage --------------------------------------------------------------------------------------------

def _bump(conn) -> None:
    conn.execute("UPDATE policy_state SET revision = revision + 1 WHERE id = 1")


def stored(conn, source: str | None = None) -> dict[str, Policy]:
    rows = conn.execute("SELECT name, definition FROM guardrails" + (" WHERE source = ?" if source else ""),
                        (source,) if source else ()).fetchall()
    return {r["name"]: from_definition(r["definition"]) for r in rows}


def put(conn, audit, policy: Policy, source: str, *, admin_id: str | None = None, takeover: bool = False) -> str:
    """Create or replace one policy; returns ``created``, ``changed`` or ``unchanged``.
    A policy of the other source with the same name is refused, unless ``takeover``
    (the management API in registry mode, where the file is no longer read)."""
    row = conn.execute("SELECT source, definition FROM guardrails WHERE name = ?", (policy.name,)).fetchone()
    if row is not None and row["source"] != source and not takeover:
        raise GuardrailError(f"guardrail {policy.name} belongs to the {row['source']} configuration")
    definition = policy.definition()
    if row is not None and row["definition"] == definition and row["source"] == source:
        return "unchanged"
    if row is None:
        conn.execute("INSERT INTO guardrails (name, source, kind, definition, created_at, updated_at)"
                     " VALUES (?,?,?,?,?,?)", (policy.name, source, policy.kind, definition, now(), now()))
    else:
        conn.execute("UPDATE guardrails SET source = ?, kind = ?, definition = ?, updated_at = ? WHERE name = ?",
                     (source, policy.kind, definition, now(), policy.name))
    _bump(conn)
    action = "created" if row is None else "changed"
    audit.write(conn, f"guardrail.{action}", guardrail=policy.name, action=policy.kind, admin_id=admin_id)
    return action


def delete(conn, audit, name: str, source: str, *, admin_id: str | None = None, takeover: bool = False) -> bool:
    row = conn.execute("SELECT source FROM guardrails WHERE name = ?", (name,)).fetchone()
    if row is None:
        return False
    if row["source"] != source and not takeover:
        raise GuardrailError(f"guardrail {name} belongs to the {row['source']} configuration")
    conn.execute("DELETE FROM guardrails WHERE name = ?", (name,))
    _bump(conn)
    audit.write(conn, "guardrail.deleted", guardrail=name, admin_id=admin_id)
    return True


# -- evaluation -------------------------------------------------------------------------------------------

def _pointer(document: Any, pointer: str) -> tuple[bool, Any]:
    value = document
    for token in pointer.split("/")[1:]:
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(value, dict) and token in value:
            value = value[token]
        elif isinstance(value, list) and token.isdigit() and int(token) < len(value):
            value = value[int(token)]
        else:
            return False, None
    return True, value


def _glob(value: str, patterns: Iterable[str], insensitive: bool) -> bool:
    if insensitive:
        value = value.casefold()
        return any(fnmatch.fnmatchcase(value, p.casefold()) for p in patterns)
    return any(fnmatch.fnmatchcase(value, p) for p in patterns)


def check_argument(policy: Policy, arguments: Any) -> str | None:
    """The reason the arguments break the constraint, or None."""
    s = policy.settings
    found, value = _pointer(arguments, s["argument"])
    if not found or value is None:
        return "a required argument is missing" if s.get("required") else None
    values = value if isinstance(value, list) else [value]
    for item in values:
        if not isinstance(item, str):
            if "allow" in s or "deny" in s:
                return "the argument is not text"
            continue
        if "max_length" in s and len(item) > s["max_length"]:
            return "the argument is too long"
        if len(item) > MAX_VALUE:
            return "the argument is too long to check"
        insensitive = bool(s.get("case_insensitive"))
        if "deny" in s and _glob(item, s["deny"], insensitive):
            return "the argument matches a denied pattern"
        if "allow" in s and not _glob(item, s["allow"], insensitive):
            return "the argument matches no allowed pattern"
    return None


def redact(policy: Policy, payload: Any) -> tuple[Any, int]:
    """The payload with every match replaced in every string, and the match count."""
    s = policy.settings
    patterns = [DETECTORS[d] for d in s["detectors"]] + [re.compile(re.escape(v)) for v in s["literals"]]
    count = 0

    def walk(value: Any) -> Any:
        nonlocal count
        if isinstance(value, str):
            for pattern in patterns:
                value, n = pattern.subn(s["replacement"], value)
                count += n
            return value
        if isinstance(value, list):
            return [walk(v) for v in value]
        if isinstance(value, dict):
            return {k: walk(v) for k, v in value.items()}
        return value

    return walk(payload), count


class RateLimiter:
    """Sliding-window counters, in memory, bounded in the number of keys."""

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self._windows: collections.OrderedDict[tuple, collections.deque] = collections.OrderedDict()
        self._lock = threading.Lock()

    def admit(self, key: tuple, limit: int, window: float) -> bool:
        at = self.clock()
        with self._lock:
            hits = self._windows.pop(key, None) or collections.deque()
            while hits and hits[0] <= at - window:
                hits.popleft()
            admitted = len(hits) < limit
            if admitted:
                hits.append(at)
            self._windows[key] = hits
            while len(self._windows) > MAX_KEYS:
                self._windows.popitem(last=False)
            return admitted


def applies(policy: Policy, principal_id: str, capability_id: str, groups: frozenset[str]) -> bool:
    if policy.principals or policy.groups:
        if principal_id not in policy.principals and not (groups & set(policy.groups)):
            return False
    for target in policy.capabilities:
        if target == "*" or target == capability_id:
            return True
        if target.endswith("/*") and capability_id.startswith(target[:-1]):
            return True
        # An upstream-wide target also covers that upstream's agent ID (a2a:<namespace>).
        if target.endswith("/*") and capability_id == target[:-2]:
            return True
    return False


class PolicyHook:
    """One policy as a hook (the dispatcher's interface): ``name``, ``stage``,
    ``mandatory`` and ``__call__``."""

    def __init__(self, engine: "Guardrails", policy: Policy):
        self.engine, self.policy = engine, policy
        self.name = f"policy:{policy.name}"
        self.stage = policy.stage
        self.mandatory = policy.mandatory

    async def __call__(self, context: HookContext) -> HookVerdict:
        policy, engine = self.policy, self.engine
        if not applies(policy, context.principal_id, context.capability_id, engine.groups(context.principal_id)):
            return HookVerdict.allow()
        if policy.kind == "rate_limit":
            if context.payload_kind != "arguments":
                return HookVerdict.allow()            # stream inputs are not separate calls
            s = policy.settings
            key = {"principal": (context.principal_id,), "capability": (context.capability_id,),
                   "principal_capability": (context.principal_id, context.capability_id)}[s["per"]]
            if engine.limiter.admit((policy.name, policy.definition()) + key, s["limit"], s["window_seconds"]):
                return HookVerdict.allow()
            return HookVerdict.deny("rate limit exceeded")
        payload = json.loads(context.payload_json)
        if policy.kind == "argument":
            reason = check_argument(policy, payload)
            return HookVerdict.allow() if reason is None else HookVerdict.deny(reason)
        redacted, count = redact(policy, payload)
        return HookVerdict.allow() if count == 0 else HookVerdict.replace(redacted, f"{count} redacted")


class Guardrails:
    """The current policies as hooks, re-read when the policy revision changes; the
    dispatcher iterates this on every call, so a change applies to the next one."""

    def __init__(self, store, static: Iterable = ()):
        self.store = store
        self.static = list(static)
        self.limiter = RateLimiter()
        self._revision: int | None = None
        self._hooks: list[PolicyHook] = []
        self._lock = threading.Lock()

    def groups(self, principal_id: str) -> frozenset[str]:
        return frozenset(r["group_id"] for r in self.store.query(
            "SELECT group_id FROM group_members WHERE principal_id = ?", (principal_id,)))

    def current(self) -> list[PolicyHook]:
        revision = self.store.query_one("SELECT revision FROM policy_state WHERE id = 1")[0]
        with self._lock:
            if revision != self._revision:
                with self.store.snapshot() as conn:
                    policies = stored(conn)
                self._hooks = [PolicyHook(self, p) for _, p in sorted(policies.items())]
                self._revision = revision
            return self._hooks

    def __iter__(self):
        try:
            hooks = self.current()
        except Exception:
            # The policies cannot be read: every stage gets a mandatory hook that
            # fails, so the dispatcher denies (fail closed).
            hooks = [_Unavailable(stage) for stage in Stage]
        return iter(self.static + list(hooks))


class _Unavailable:
    mandatory = True

    def __init__(self, stage: Stage):
        self.stage, self.name = stage, "policy:unavailable"

    async def __call__(self, context: HookContext) -> HookVerdict:
        raise RuntimeError("the guardrail policies cannot be read")
