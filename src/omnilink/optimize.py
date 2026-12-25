"""Agent and tool calling optimization (5b): smaller listings, never wider ones.

Every client (principal) has a **calling profile**, ``full`` by default:

- ``full``: today's listing, unchanged.
- ``compact``: each tool's description is cut to its first sentence (at most
  ``COMPACT_DESCRIPTION`` characters), and the schema annotations a model does not
  need to call the tool (``description``, ``title``, ``examples``, ``$comment``) are
  removed from its input and output schemas. Validation keywords are never touched,
  so a compact schema accepts exactly the same arguments; the core still validates
  every call against the capability's full schema.
- ``search``: the listing is two meta-tools instead of every tool:
  ``omnilink_search`` (find the caller's own tools by words, with compact
  descriptions and schemas) and ``omnilink_call`` (call one of them by name). The
  listing stays the same size however many tools the caller holds.

**Nothing here decides authority.** The tools a profile shows or finds are always
the evaluator's visible set for that caller (``Evaluator.visible``), and every call,
including ``omnilink_call``, goes through the dispatcher exactly as before: one
audited authorization, input validation, the send boundary and the guardrails. The
listing cache is keyed by the policy revision (which every grant, catalogue,
principal and guardrail change moves) and the caller's credential, and the
credential is still checked again before any listing is released.

Sizes are measured in exact UTF-8 bytes of what a client receives; ``estimate_tokens``
is a documented approximation (bytes / 4), with no tokenizer dependency.
"""
from __future__ import annotations

import re
from typing import Any

PROFILES = ("full", "compact", "search")
COMPACT_DESCRIPTION = 160
ANNOTATIONS = frozenset({"description", "title", "examples", "$comment"})
# Keywords whose value is a mapping of names to subschemas: those names are property
# names, never annotations, and are kept.
_NAMED = frozenset({"properties", "patternProperties", "$defs", "definitions", "dependentSchemas"})
_SCHEMA_LISTS = frozenset({"allOf", "anyOf", "oneOf", "prefixItems"})
_SCHEMA_VALUES = frozenset({"items", "additionalProperties", "not", "contains", "propertyNames", "if", "then",
                            "else", "unevaluatedItems", "unevaluatedProperties", "additionalItems"})
_WORD = re.compile(r"[a-z0-9]+")
MAX_QUERY = 256
MAX_RESULTS = 25


def compact_description(text: str | None) -> str | None:
    """The first sentence or line, whitespace collapsed, at most COMPACT_DESCRIPTION
    characters."""
    if not text:
        return text
    collapsed = " ".join(text.split())
    end = len(collapsed)
    for marker in (". ", "\n"):
        at = collapsed.find(marker)
        if 0 < at < end:
            end = at + 1
    first = collapsed[:end].strip()
    if len(first) > COMPACT_DESCRIPTION:
        first = first[:COMPACT_DESCRIPTION - 1].rstrip() + "…"
    return first


def compact_schema(schema: Any) -> Any:
    """A schema without annotation keywords; validation keywords are unchanged."""
    if isinstance(schema, list):
        return [compact_schema(s) for s in schema]
    if not isinstance(schema, dict):
        return schema
    out = {}
    for key, value in schema.items():
        if key in ANNOTATIONS:
            continue
        if key in _NAMED and isinstance(value, dict):
            out[key] = {name: compact_schema(sub) for name, sub in value.items()}
        elif key in _SCHEMA_LISTS and isinstance(value, list):
            out[key] = [compact_schema(sub) for sub in value]
        elif key in _SCHEMA_VALUES:
            out[key] = compact_schema(value)
        else:
            out[key] = value
    return out


def words(text: str) -> list[str]:
    return _WORD.findall(text.lower())


def score(query: list[str], name: str, description: str) -> int:
    """How well a tool matches the query words: a word in the name counts three
    times, in the description once."""
    name_words, description_words = set(words(name.replace("_", " "))), words(description or "")
    return sum(3 * (w in name_words) + description_words.count(w) for w in query)


def search(entries: list[tuple[str, str]], query: str, limit: int) -> list[str]:
    """The names (of ``(name, description)`` entries, already the caller's own) that
    best match ``query``: highest score first, then by name; all of them (by name) for
    an empty query."""
    terms = words(query)[:32]
    if not terms:
        return sorted(name for name, _ in entries)[:limit]
    scored = [(score(terms, name, description), name) for name, description in entries]
    return [name for s, name in sorted(scored, key=lambda t: (-t[0], t[1])) if s > 0][:limit]


def size(value: Any) -> int:
    """Exact UTF-8 bytes of a JSON value as a client receives it."""
    import json
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode())


def estimate_tokens(byte_count: int) -> int:
    """A documented approximation: about four bytes per token for English text and JSON."""
    return (byte_count + 3) // 4
