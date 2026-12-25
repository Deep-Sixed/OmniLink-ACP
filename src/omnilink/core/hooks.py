"""Guardrail and plugin hook interfaces (invariant 6). Interfaces only: no loading.

Hooks run in a fixed stage order around every invocation. A hook receives an
immutable ``HookContext`` and returns a ``HookVerdict``, which can only allow,
deny, or replace the JSON payload of its stage (arguments before the call, a
result or stream event after it). Nothing in a verdict can name a principal,
capability, upstream, destination or credential, so a hook cannot rewrite who,
what or where; a changed route would be a new invocation, authorized from scratch.

The dispatcher enforces the rest:

- only ``PRE_INVOKE`` may replace arguments or input events and only ``POST_INVOKE``
  may replace results, errors, stream events, task artifacts or task status; a
  replacement at any other stage is treated as a hook failure;
- replaced arguments (and results, where the capability declares an output schema)
  are validated again against the capability's schema, and every replacement is
  bounded by the same size budget as the payload it replaces;
- a hook that raises, times out or returns anything but a ``HookVerdict`` fails:
  a mandatory hook then denies the call, an optional one is skipped and audited.

Plugins are untrusted until contained (architecture, boundary 5). The manifest
type is defined here; plugins are loaded only by ``omnilink.plugins`` (5a-2), inside
its enforced containment. ``load_plugin`` here still refuses: there is no other,
uncontained way to load one.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Protocol

from .model import Binding, canonical_json


class Stage(StrEnum):
    VALIDATE = "validate"
    POLICY = "policy"
    RATE_LIMIT = "rate_limit"
    PRE_INVOKE = "pre_invoke"
    POST_INVOKE = "post_invoke"


STAGE_ORDER = (Stage.VALIDATE, Stage.POLICY, Stage.RATE_LIMIT, Stage.PRE_INVOKE)


class Action(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    REPLACE = "replace"


@dataclass(frozen=True)
class HookContext:
    stage: Stage
    principal_id: str
    capability_id: str
    binding: Binding
    request_id: str
    mode: str
    payload_json: str
    # What the payload is: "arguments" or "input" (pre-invoke stages); "result", "error",
    # "event:<kind>", "artifact" or "task_status" (post-invoke). Every payload a model or
    # caller can see passes the post-invoke hooks.
    payload_kind: str = "arguments"


@dataclass(frozen=True)
class HookVerdict:
    action: Action
    reason: str = ""
    replacement_json: str | None = None

    @classmethod
    def allow(cls) -> "HookVerdict":
        return cls(Action.ALLOW)

    @classmethod
    def deny(cls, reason: str) -> "HookVerdict":
        return cls(Action.DENY, reason)

    @classmethod
    def replace(cls, value: Any, reason: str = "") -> "HookVerdict":
        return cls(Action.REPLACE, reason, canonical_json(value))


class Hook(Protocol):
    name: str
    stage: Stage
    mandatory: bool

    async def __call__(self, context: HookContext) -> HookVerdict: ...


# -- plugins (5a) ---------------------------------------------------------------------

_PLUGIN_NAME = re.compile(r"[a-z][a-z0-9-]{0,63}")
PERMISSIONS = frozenset({"hook:validate", "hook:policy", "hook:rate_limit", "hook:pre_invoke",
                         "hook:post_invoke", "egress", "storage"})


@dataclass(frozen=True)
class PluginManifest:
    """What a plugin *requests*. Every permission defaults to deny and is approved by
    an operator; what the plugin can reach is enforced outside it (5a)."""
    name: str
    version: str
    requested_permissions: frozenset[str]

    def __post_init__(self):
        if not isinstance(self.name, str) or not _PLUGIN_NAME.fullmatch(self.name):
            raise ValueError("invalid plugin name")
        unknown = set(self.requested_permissions) - PERMISSIONS
        if unknown:
            raise ValueError(f"unknown plugin permissions: {sorted(unknown)}")


class PluginLoadingDisabled(RuntimeError):
    pass


def load_plugin(manifest: PluginManifest, approved_permissions: frozenset[str]) -> None:
    """Always refused: plugins load only through ``omnilink.plugins.PluginHost``,
    inside the 5a-2 containment. Admin approval alone is never sufficient."""
    raise PluginLoadingDisabled("plugins load only inside the 5a-2 containment (omnilink.plugins)")
