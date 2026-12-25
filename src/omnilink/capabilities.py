"""Protocol-qualified capability identifiers: the only key the policy evaluates.

Grammar: ``<protocol>:<namespace>/<name>``

- protocol: lower-case token (``mcp``, ``a2a``, ``rest``, ``grpc`` or a future
  adapter). A grant for a protocol the gateway does not serve never matches.
- namespace: the upstream's registered namespace, ``[a-z][a-z0-9-]{0,23}``; it
  can never contain ``/`` or ``__``.
- name: everything after the first ``/``, exactly as the upstream names the
  capability (an MCP tool, an A2A skill, a REST operation, a gRPC method). It may
  contain ``/``, ``:`` or ``.``, so identifiers are built from registered parts
  and compared whole; they are never split from caller input to route a call.

Grants match exact identifiers; ``*`` in a name is a literal character. If
patterns are added later they will be a separate, explicit grant type, so an
existing exact grant is never reinterpreted as a pattern.

**Agent IDs** (4b): ``a2a:<namespace>``, with no ``/``, names an A2A agent as a
whole. An A2A message cannot name the skill that will handle it, so a send is
authorized against the agent with an explicit agent-level grant (invariant 5),
never against a skill. An agent ID never parses as a capability ID, and the
reverse, so the two can never be confused.
"""
from __future__ import annotations

import re

NAMESPACE = re.compile(r"[a-z][a-z0-9-]{0,23}")
_PROTOCOL = re.compile(r"[a-z][a-z0-9]{0,15}")
MAX_NAME = 256


class CapabilityError(ValueError):
    pass


def _check_parts(protocol: object, namespace: object, name: object) -> None:
    if not isinstance(protocol, str) or not _PROTOCOL.fullmatch(protocol):
        raise CapabilityError("capability must start with a lower-case protocol and ':'")
    if not isinstance(namespace, str) or not NAMESPACE.fullmatch(namespace):
        raise CapabilityError("capability namespace must match [a-z][a-z0-9-]{0,23} followed by '/'")
    if (not isinstance(name, str) or not name or len(name) > MAX_NAME
            or any(ord(c) < 32 or ord(c) == 127 for c in name)):
        raise CapabilityError(f"capability name must be 1-{MAX_NAME} printable characters")


def capability_id(protocol: str, namespace: str, name: str) -> str:
    # Each part is validated on its own before joining, so a namespace such as
    # "a/b" cannot produce a well-formed ID that parses back as namespace "a".
    _check_parts(protocol, namespace, name)
    return f"{protocol}:{namespace}/{name}"


def parse_capability(value: object) -> tuple[str, str, str]:
    if not isinstance(value, str):
        raise CapabilityError("capability must be a string")
    protocol, sep, rest = value.partition(":")
    namespace, slash, name = rest.partition("/")
    if not sep:
        raise CapabilityError("capability must start with a lower-case protocol and ':'")
    if not slash:
        raise CapabilityError("capability namespace must match [a-z][a-z0-9-]{0,23} followed by '/'")
    _check_parts(protocol, namespace, name)
    return protocol, namespace, name


def legacy_tool_to_capability(exposed: str) -> str | None:
    """Translate a Phase 2a/2b ``namespace__tool`` grant, for migration messages only."""
    namespace, sep, tool = exposed.partition("__")
    if not sep or not tool or not NAMESPACE.fullmatch(namespace):
        return None
    try:
        return capability_id("mcp", namespace, tool)
    except CapabilityError:
        return None


def agent_id(namespace: str) -> str:
    if not isinstance(namespace, str) or not NAMESPACE.fullmatch(namespace):
        raise CapabilityError("agent namespace must match [a-z][a-z0-9-]{0,23}")
    return f"a2a:{namespace}"


def parse_agent_id(value: object) -> str | None:
    """The namespace of an agent ID (``a2a:<namespace>``), or None if ``value`` is not one."""
    if not isinstance(value, str) or not value.startswith("a2a:"):
        return None
    namespace = value[4:]
    return namespace if NAMESPACE.fullmatch(namespace) else None


# What an agent-level call carries (4b): one A2A message from the caller, in the
# A2A JSON form of its parts. The adapter converts it; the core only bounds it.
AGENT_MESSAGE_SCHEMA = {
    "type": "object", "additionalProperties": False, "required": ["parts"],
    "properties": {
        "parts": {"type": "array", "minItems": 1, "maxItems": 16, "items": {
            "type": "object", "additionalProperties": False,
            "properties": {"text": {"type": "string", "maxLength": 1 << 20},
                           "data": {},
                           "mediaType": {"type": "string", "maxLength": 128}},
            "oneOf": [{"required": ["text"]}, {"required": ["data"]}]}},
        "metadata": {"type": "object", "maxProperties": 16},
    },
}
