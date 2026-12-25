"""Protocol-neutral domain records."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any


def canonical_json(value: Any) -> str:
    """Deterministic JSON. NaN and infinities are refused (they are not JSON)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


@dataclass(frozen=True)
class CanonicalCapability:
    """A detached, immutable serialization of a descriptor.

    The JSON strings here are exactly what is persisted, and ``revision`` is the
    hash of exactly these strings, so the stored metadata can never differ from the
    content that was hashed (and later approved).
    """
    name: str
    description: str
    input_schema: str
    output_schema: str | None
    annotations: str
    required_scopes: str
    revision: str


@dataclass(frozen=True)
class CapabilityDescriptor:
    """What an adapter discovered for one capability of an upstream.

    Everything here except ``name`` is untrusted metadata from the upstream. All of
    it (description included, because calling models read it) feeds the capability
    revision, so any change suspends existing grants until re-approved. Adapters
    that have further execution-affecting metadata must fold it into these fields
    (3a-2 adapter contract).
    """
    name: str
    description: str = ""
    input_schema: dict = field(default_factory=dict)
    output_schema: dict | None = None
    annotations: dict = field(default_factory=dict)
    required_scopes: tuple[str, ...] = ()

    def canonical(self) -> CanonicalCapability:
        """Validate and serialize once; raise ValueError on invalid metadata."""
        if not isinstance(self.name, str) or not isinstance(self.description, str):
            raise ValueError("capability name and description must be strings")
        if not isinstance(self.input_schema, dict) or not isinstance(self.annotations, dict):
            raise ValueError("input_schema and annotations must be JSON objects")
        if self.output_schema is not None and not isinstance(self.output_schema, dict):
            raise ValueError("output_schema must be a JSON object or None")
        scopes = list(self.required_scopes)
        if isinstance(self.required_scopes, str) or not all(isinstance(s, str) for s in scopes):
            raise ValueError("required_scopes must be a sequence of strings")
        input_schema = canonical_json(self.input_schema)
        output_schema = canonical_json(self.output_schema) if self.output_schema is not None else None
        annotations = canonical_json(self.annotations)
        required_scopes = canonical_json(sorted(set(scopes)))
        material = canonical_json([self.name, self.description, input_schema, output_schema,
                                   annotations, required_scopes])
        return CanonicalCapability(self.name, self.description, input_schema, output_schema,
                                   annotations, required_scopes,
                                   hashlib.sha256(material.encode()).hexdigest())

    def revision(self) -> str:
        return self.canonical().revision


@dataclass(frozen=True)
class Binding:
    """The exact state a grant is (or is about to be) approved against.

    For capability targets it names the upstream ID and revision, the catalogue
    snapshot and the capability revision; for upstream targets only the upstream ID
    and revision. Administrators read a binding, review it, and pass it back when
    granting or approving; a mismatch is refused rather than silently rebound.
    """
    upstream_id: str
    upstream_revision: int
    snapshot_id: int | None = None
    capability_revision: str | None = None
    activation: int | None = None

    def authority(self) -> tuple:
        """What authorizes a call: everything except the snapshot ID, which changes on
        an unchanged refresh. ``activation`` changes whenever a capability (re)appears
        or changes, so an identical capability that was removed and came back never
        has the authority of its earlier activation."""
        return (self.upstream_id, self.upstream_revision, self.capability_revision, self.activation)


def same_authority(a: "Binding | None", b: "Binding | None") -> bool:
    return a is not None and b is not None and a.authority() == b.authority()


@dataclass(frozen=True)
class Upstream:
    id: str
    namespace: str
    protocol: str
    destination: dict
    credential_ref: str | None
    flags: dict
    enabled: bool
    state: str
    revision: int
    current_snapshot_id: int | None


@dataclass(frozen=True)
class Capability:
    capability_id: str
    upstream_id: str
    name: str
    revision: str
    description: str
    input_schema: dict
    output_schema: dict | None
    annotations: dict
    required_scopes: tuple[str, ...]


@dataclass(frozen=True)
class Grant:
    id: int
    subject_kind: str
    subject_id: str
    effect: str
    target_kind: str
    target: str
    upstream_id: str | None
    upstream_revision: int | None
    capability_revision: str | None
    scopes: tuple[str, ...]
    state: str
    suspended_reason: str | None


@dataclass(frozen=True)
class Decision:
    """An authorization outcome.

    An allow carries the immutable ``binding`` it was decided against; dispatch
    (3a-2) must route to exactly that upstream ID, revision and snapshot and never
    re-resolve the capability by name.
    """
    allowed: bool
    reason: str
    policy_revision: int
    capability_id: str | None = None
    binding: Binding | None = None
