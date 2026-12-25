"""Versioned contract schemas for agent collaboration (AC-M1, work package M1-A).

The schemas are JSON Schema 2020-12 documents shipped in this package under ``v1/``.
They describe the request envelope, the error taxonomy, the audit-correlation record and
the usage observation that OmniLink, QuorumGit and ContextBridge exchange. The
specification is ``docs/agent-collaboration-contracts.md``.

This module only loads and checks documents. Nothing in OmniLink calls it yet: wiring a
contract into a request path is later work, behind its own feature flag.

Readers fail closed: an unknown ``schema_version`` is refused, never interpreted.
"""
from __future__ import annotations

import json
import math
import re
from datetime import datetime
from functools import cache
from importlib import resources
from typing import Any

import jsonschema
from jsonschema import validators

SCHEMA_VERSION = "1.0"
NAMES = ("envelope", "error", "audit-correlation", "usage-observation")
_UTC_RFC3339 = re.compile(
    r"^([0-9]{4})-([0-9]{2})-([0-9]{2})T([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9])"
    r"(\.[0-9]{1,6})?Z$(?!\n)"
)


def _is_finite_number(_checker: Any, instance: object) -> bool:
    if isinstance(instance, bool):
        return False
    if isinstance(instance, int):
        return True
    return isinstance(instance, float) and math.isfinite(instance)


_STRICT_TYPE_CHECKER = jsonschema.Draft202012Validator.TYPE_CHECKER.redefine(
    "number", _is_finite_number
)
_STRICT_VALIDATOR_CLS = validators.extend(
    jsonschema.Draft202012Validator,
    type_checker=_STRICT_TYPE_CHECKER,
)


class ContractError(ValueError):
    """A document does not satisfy its contract. ``problems`` lists every violation."""

    def __init__(self, name: str, problems: list[str]):
        super().__init__(f"{name}: " + "; ".join(problems))
        self.name = name
        self.problems = problems


@cache
def _format_checker() -> jsonschema.FormatChecker:
    checker = jsonschema.FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_datetime(value: object) -> bool:
        if not isinstance(value, str):
            return True
        match = _UTC_RFC3339.match(value)
        if not match:
            return False
        year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
        datetime(year, month, day, hour, minute, second)
        return True

    return checker


@cache
def _validator(name: str) -> jsonschema.Draft202012Validator:
    if name not in NAMES:
        raise KeyError(f"unknown contract: {name!r}")
    text = (resources.files(__package__) / "v1" / f"{name}.schema.json").read_text("utf-8")
    document = json.loads(text)
    jsonschema.Draft202012Validator.check_schema(document)
    return _STRICT_VALIDATOR_CLS(document, format_checker=_format_checker())


def schema(name: str) -> dict[str, Any]:
    """A copy of the named v1 schema."""
    return json.loads(json.dumps(_validator(name).schema))


def problems(name: str, document: Any) -> list[str]:
    """Every way ``document`` violates the named contract; empty when it conforms."""
    found = []
    for error in sorted(_validator(name).iter_errors(document), key=lambda e: list(e.path)):
        where = "/".join(str(p) for p in error.path) or "(document)"
        found.append(f"{where}: {error.message}")
    return found


def validate(name: str, document: Any) -> None:
    """Raise ContractError unless ``document`` conforms to the named contract."""
    found = problems(name, document)
    if found:
        raise ContractError(name, found)


def error_taxonomy() -> dict[str, tuple[str, str]]:
    """Each error code with the category and retry rule the error contract fixes for it."""
    table = {}
    for branch in _validator("error").schema["oneOf"]:
        p = branch["properties"]
        table[p["code"]["const"]] = (p["category"]["const"], p["retry"]["const"])
    return table


__all__ = ["NAMES", "SCHEMA_VERSION", "ContractError", "error_taxonomy", "problems", "schema",
           "validate"]
