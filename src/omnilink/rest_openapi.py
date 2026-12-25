"""OpenAPI documents as REST capabilities (4c-1): bounded, untrusted, deterministic.

An OpenAPI document is upstream metadata, as untrusted as an MCP tool list or an
Agent Card. This module turns one into capability descriptors and refuses or drops
whatever it cannot represent safely. Nothing in a document routes a call: requests
always go to the operator's registered base URL (``rest_backend``).

**Accepted documents** (the owner's decision): OpenAPI 3.0.x and 3.1.x, as JSON or
YAML, at most ``MAX_DOCUMENT_BYTES``, nested at most ``MAX_DEPTH`` deep with at most
``MAX_NODES`` values. JSON is parsed strictly (no NaN, no duplicate keys). YAML is
read with a safe loader that refuses aliases and anchors (no expansion bombs),
duplicate keys and non-JSON values; timestamps stay strings. Swagger 2.0 and any
other version are refused.

**References**: only local ones. In schemas, ``#/components/schemas/<name>`` is kept
as a reference into the input schema's ``$defs`` (so recursive schemas stay
finite); ``#/components/parameters/<name>``, ``#/components/requestBodies/<name>``
and ``#/components/pathItems/<name>`` are inlined. External or remote references,
and any other pointer, make the operation unavailable. The JSON Schema keywords that
change how references resolve (``$id``, ``$anchor``, ``$dynamicRef``,
``$dynamicAnchor``, ``$recursiveRef``, ``$schema``, ``$vocabulary``) are refused.

**Identity** (architecture, decided): ``rest:<namespace>/<METHOD> <path template>``.
The template is canonicalized: printable ASCII only (RFC 3986), percent-encoding
normalized (unreserved characters decoded, hex upper-cased), no ``.`` or ``..``
segments, no empty segments, no query or fragment, and each ``{name}`` must be a
whole template expression with a name in ``[A-Za-z0-9._-]{1,64}``. A document in
which two operations canonicalize to the same route (the same method and the same
template with variable names ignored) is refused as a whole. ``operationId`` is
display metadata only.

**Inputs.** Each operation's input schema has up to four members: ``path``,
``query``, ``headers`` (objects of the declared parameters) and ``body`` (the
``application/json`` request body). The schema is JSON Schema 2020-12: 3.0 schemas
are translated (``nullable``, boolean ``exclusiveMinimum``/``exclusiveMaximum``),
3.1 schemas are used as they are. The core validates every call against it before
anything is sent.

- Path parameters are required and primitive; query parameters primitive or arrays
  of primitives (style ``form``, exploded); header parameters primitive and never a name that
  could carry credentials or change framing (``FORBIDDEN_HEADERS``, any
  ``proxy-``/``sec-``/``x-forwarded-`` header). Cookie parameters are not supported.
- A request body is used only through ``application/json`` (or a ``+json`` type).

A parameter or body the proxy cannot carry is dropped when optional; when required,
the operation is not exposed, and the reason is reported.

**Outputs** are not schema-validated (the owner's decision); the adapter bounds them.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

import jsonschema
import yaml

from .core.model import CapabilityDescriptor, canonical_json

MAX_DOCUMENT_BYTES = 4 << 20
MAX_DEPTH = 64
MAX_NODES = 200_000
MAX_OPERATIONS = 512
MAX_REF_CHAIN = 8
MAX_SCHEMA_BYTES = 64 << 10             # one operation's input schema: the dispatcher's bound
MAX_DESCRIPTION = 2048
METHODS = ("get", "put", "post", "delete", "options", "head", "patch")
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
VARIABLE = re.compile(r"[A-Za-z0-9._-]{1,64}")
COMPONENT = re.compile(r"[A-Za-z0-9._-]{1,128}")
OPERATION_ID = re.compile(r"[A-Za-z0-9_-]{1,48}")
HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")
QUERY_NAME = re.compile(r"[A-Za-z0-9._~-]{1,128}")
# Path characters allowed literally (RFC 3986 pchar without '%', which is handled
# separately); '{' and '}' delimit template expressions.
_PCHAR = re.compile(r"[A-Za-z0-9\-._~!$&'()*+,;=:@]")
_UNRESERVED = re.compile(r"[A-Za-z0-9\-._~]")
_VERSION = re.compile(r"3\.(0|1)\.\d{1,3}(-[A-Za-z0-9.]{1,32})?")
_REF_KEYWORDS = frozenset({"$id", "$anchor", "$dynamicRef", "$dynamicAnchor", "$recursiveRef", "$recursiveAnchor",
                           "$schema", "$vocabulary"})
# Headers a caller may never set through a parameter: credentials, cookies, framing,
# hop-by-hop and routing headers. The upstream's own credential header is refused
# too (``rest_backend``).
FORBIDDEN_HEADERS = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie", "host", "content-length", "content-type",
    "transfer-encoding", "connection", "keep-alive", "te", "trailer", "upgrade", "expect", "accept-encoding",
    "forwarded", "via", "x-real-ip", "x-api-key", "api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token",
    "a2a-version", "traceparent", "tracestate",
})
_FORBIDDEN_PREFIXES = ("proxy-", "sec-", "x-forwarded-")
_PRIMITIVE = {"string", "integer", "number", "boolean"}
# 3.0 keywords with no 2020-12 meaning, removed; everything else is kept.
_DROP_30 = frozenset({"nullable", "example", "xml", "externalDocs", "discriminator"})


class DocumentError(ValueError):
    """The document cannot be used at all."""


class Unavailable(ValueError):
    """One operation (or the part of it being converted) cannot be exposed."""


# -- loading ----------------------------------------------------------------------------------------

def _no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise DocumentError("duplicate key in the document")
        out[key] = value
    return out


def _reject_constant(name):
    raise DocumentError("the document contains a non-JSON number")


class _Loader(yaml.SafeLoader):
    """Safe YAML without aliases, duplicate keys or non-JSON scalars."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise DocumentError("YAML aliases are not accepted")
        event = self.peek_event()
        if getattr(event, "anchor", None):
            raise DocumentError("YAML anchors are not accepted")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        keys = set()
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise DocumentError("YAML merge keys are not accepted")
            key = self.construct_object(key_node, deep=deep)
            if key in keys:
                raise DocumentError("duplicate key in the document")
            keys.add(key)
        return super().construct_mapping(node, deep=deep)


# Timestamps and binary data stay strings; sets and other Python types are refused.
_Loader.yaml_implicit_resolvers = {k: [(tag, rx) for tag, rx in v if tag != "tag:yaml.org,2002:timestamp"]
                                   for k, v in yaml.SafeLoader.yaml_implicit_resolvers.items()}
for _tag in ("tag:yaml.org,2002:binary", "tag:yaml.org,2002:set", "tag:yaml.org,2002:omap",
             "tag:yaml.org,2002:pairs", "tag:yaml.org,2002:timestamp"):
    _Loader.add_constructor(_tag, lambda loader, node: (_ for _ in ()).throw(DocumentError("unsupported YAML type")))


def _jsonable(value: Any, depth: int = 0, count: list | None = None) -> Any:
    """A copy of ``value`` as plain JSON, bounded in depth and size. Integer mapping
    keys (YAML ``200:`` response codes) become strings; other keys are refused."""
    count = count if count is not None else [0]
    count[0] += 1
    if count[0] > MAX_NODES:
        raise DocumentError("the document has too many values")
    if depth > MAX_DEPTH:
        raise DocumentError("the document is nested too deeply")
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if isinstance(key, bool) or not isinstance(key, (str, int)):
                raise DocumentError("the document has a non-string key")
            key = str(key)
            if key in out:
                raise DocumentError("duplicate key in the document")
            out[key] = _jsonable(item, depth + 1, count)
        return out
    if isinstance(value, list):
        return [_jsonable(item, depth + 1, count) for item in value]
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise DocumentError("the document contains a non-JSON number")
        return value
    raise DocumentError("the document contains a non-JSON value")


def load_document(body: bytes) -> dict:
    """A bounded OpenAPI 3.0 or 3.1 document from JSON or YAML bytes."""
    if len(body) > MAX_DOCUMENT_BYTES:
        raise DocumentError("the document is too large")
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DocumentError("the document is not UTF-8") from exc
    stripped = text.lstrip("﻿ \t\r\n")
    try:
        if stripped.startswith("{"):
            data = json.loads(stripped, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
        else:
            data = yaml.load(stripped, Loader=_Loader)          # noqa: S506 - a safe loader subclass
    except DocumentError:
        raise
    except (ValueError, TypeError, yaml.YAMLError, RecursionError) as exc:
        raise DocumentError("the document is not valid JSON or YAML") from exc
    data = _jsonable(data)
    if not isinstance(data, dict):
        raise DocumentError("the document is not an object")
    if "swagger" in data:
        raise DocumentError("Swagger 2.0 documents are not accepted; use OpenAPI 3.0 or 3.1")
    version = data.get("openapi")
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise DocumentError("the document must be OpenAPI 3.0.x or 3.1.x")
    if not isinstance(data.get("paths", {}), dict):
        raise DocumentError("paths must be an object")
    return data


# -- path templates -----------------------------------------------------------------------------------

def canonical_template(path: Any) -> tuple[str, tuple[str, ...]]:
    """The canonical form of a path template and its variable names, in order."""
    if not isinstance(path, str) or not path.startswith("/") or len(path) > 200:
        raise Unavailable("the path must start with '/' and be at most 200 characters")
    if any(ord(c) < 0x21 or ord(c) > 0x7e for c in path):
        raise Unavailable("the path must be printable ASCII")
    if "?" in path or "#" in path:
        raise Unavailable("the path must not contain a query or fragment")
    variables: list[str] = []
    segments = path[1:].split("/")
    out = []
    for index, segment in enumerate(segments):
        if segment == "" and index != len(segments) - 1:
            raise Unavailable("the path has an empty segment")
        canonical = []
        i = 0
        while i < len(segment):
            c = segment[i]
            if c == "{":
                end = segment.find("}", i)
                if end < 0:
                    raise Unavailable("unbalanced '{' in the path")
                name = segment[i + 1:end]
                if not VARIABLE.fullmatch(name):
                    raise Unavailable("a path variable name must match [A-Za-z0-9._-]{1,64}")
                if name in variables:
                    raise Unavailable("a path variable appears twice")
                variables.append(name)
                canonical.append("{" + name + "}")
                i = end + 1
            elif c == "}":
                raise Unavailable("unbalanced '}' in the path")
            elif c == "%":
                hex_ = segment[i + 1:i + 3]
                if len(hex_) != 2 or not all(h in "0123456789abcdefABCDEF" for h in hex_):
                    raise Unavailable("invalid percent-encoding in the path")
                char = chr(int(hex_, 16))
                canonical.append(char if _UNRESERVED.fullmatch(char) else "%" + hex_.upper())
                i += 3
            elif _PCHAR.fullmatch(c):
                canonical.append(c)
                i += 1
            else:
                raise Unavailable("the path contains a character that must be percent-encoded")
        text = "".join(canonical)
        if unquote(text) in (".", ".."):
            raise Unavailable("the path has a '.' or '..' segment")
        out.append(text)
    return "/" + "/".join(out), tuple(variables)


def route_key(method: str, template: str) -> str:
    """The route a template matches, with variable names ignored: two operations with
    the same key are ambiguous."""
    return method + " " + re.sub(r"\{[^}]*\}", "{}", template)


# -- references ---------------------------------------------------------------------------------------

def _component(document: dict, ref: Any, kind: str) -> tuple[str, Any]:
    if not isinstance(ref, str) or not ref.startswith(f"#/components/{kind}/"):
        raise Unavailable("only local references to components are supported")
    name = ref[len(f"#/components/{kind}/"):]
    if not COMPONENT.fullmatch(name):
        raise Unavailable("unsupported component reference")
    found = document.get("components", {}).get(kind, {}) if isinstance(document.get("components"), dict) else {}
    if not isinstance(found, dict) or name not in found:
        raise Unavailable("unresolved reference")
    return name, found[name]


def _deref(document: dict, value: Any, kind: str) -> Any:
    """Inline a parameter, request body or path item reference (bounded chain)."""
    for _ in range(MAX_REF_CHAIN):
        if isinstance(value, dict) and "$ref" in value:
            _, value = _component(document, value["$ref"], kind)
        else:
            return value
    raise Unavailable("the reference chain is too long")


@dataclass
class _Schemas:
    """Converts schemas of one operation, collecting the referenced components."""
    document: dict
    v30: bool
    defs: dict = field(default_factory=dict)

    def convert(self, schema: Any, depth: int = 0) -> Any:
        if depth > MAX_DEPTH:
            raise Unavailable("the schema is nested too deeply")
        if isinstance(schema, bool):
            return schema
        if not isinstance(schema, dict):
            raise Unavailable("a schema must be an object")
        for keyword in _REF_KEYWORDS:
            if keyword in schema:
                raise Unavailable(f"the schema keyword {keyword} is not supported")
        if "$ref" in schema:
            name, target = _component(self.document, schema["$ref"], "schemas")
            if name not in self.defs:
                self.defs[name] = True                 # placeholder: recursion terminates here
                self.defs[name] = self.convert(target, depth + 1)
            ref = {"$ref": f"#/$defs/{name}"}
            if self.v30:
                return ref                              # 3.0: siblings of $ref are ignored
            rest = {k: v for k, v in schema.items() if k != "$ref"}
            return {"allOf": [ref, self.convert(rest, depth + 1)]} if rest else ref
        out = {}
        for key, value in schema.items():
            if self.v30 and key in _DROP_30:
                continue
            if key in ("properties", "patternProperties", "$defs", "definitions", "dependentSchemas"):
                if not isinstance(value, dict):
                    raise Unavailable(f"{key} must be an object")
                out[key] = {k: self.convert(v, depth + 1) for k, v in value.items()}
            elif key in ("items", "additionalProperties", "not", "contains", "propertyNames", "if", "then",
                         "else", "unevaluatedItems", "unevaluatedProperties", "additionalItems"):
                if isinstance(value, list) and key == "items":
                    out[key] = [self.convert(v, depth + 1) for v in value]
                else:
                    out[key] = self.convert(value, depth + 1)
            elif key in ("allOf", "anyOf", "oneOf", "prefixItems"):
                if not isinstance(value, list):
                    raise Unavailable(f"{key} must be a list")
                out[key] = [self.convert(v, depth + 1) for v in value]
            else:
                out[key] = copy.deepcopy(value)
        if self.v30:
            for keyword, plain in (("exclusiveMinimum", "minimum"), ("exclusiveMaximum", "maximum")):
                flag = schema.get(keyword)
                if isinstance(flag, bool):
                    out.pop(keyword, None)
                    if flag and plain in schema:
                        out[keyword] = out.pop(plain)
            if schema.get("nullable") is True:
                if isinstance(out.get("type"), str):
                    out["type"] = [out["type"], "null"]
                if isinstance(out.get("enum"), list) and None not in out["enum"]:
                    out["enum"] = out["enum"] + [None]
        return out

    def finish(self, root: dict) -> dict:
        if self.defs:
            root["$defs"] = dict(sorted(self.defs.items()))
        return root


def _primitive_type(schema: Any) -> str | None:
    """The single primitive JSON type of a (converted) parameter schema, if it has one."""
    if not isinstance(schema, dict):
        return None
    kind = schema.get("type")
    if isinstance(kind, list):
        kinds = [k for k in kind if k != "null"]
        kind = kinds[0] if len(kinds) == 1 else None
    return kind if kind in _PRIMITIVE else None


# -- operations ---------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Operation:
    method: str
    template: str
    descriptor: CapabilityDescriptor


@dataclass
class Discovered:
    operations: list[Operation]
    unavailable: list[str]           # "<METHOD> <path>: reason"
    servers: list[str]               # the document's server URLs: shown, never used to route


def _text(value: Any, limit: int = MAX_DESCRIPTION) -> str:
    if not isinstance(value, str):
        return ""
    value = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", value)
    return value[:limit]


def _header_allowed(name: str, forbidden: str | None) -> bool:
    lower = name.lower()
    return bool(HEADER_NAME.fullmatch(name)) and lower not in FORBIDDEN_HEADERS \
        and not lower.startswith(_FORBIDDEN_PREFIXES) and lower != forbidden


def _parameter_schema(schemas: _Schemas, parameter: dict) -> Any:
    if "content" in parameter:
        raise Unavailable("parameters with content are not supported")
    return schemas.convert(parameter.get("schema", {}))


def _parameters(document: dict, schemas: _Schemas, path_item: dict, operation: dict, variables: tuple[str, ...],
                notes: list[str], forbidden: str | None) -> dict[str, dict]:
    merged: dict[tuple[str, str], dict] = {}
    for source in (path_item.get("parameters", []), operation.get("parameters", [])):
        if not isinstance(source, list):
            raise Unavailable("parameters must be a list")
        for raw in source:
            parameter = _deref(document, raw, "parameters")
            if not isinstance(parameter, dict) or not isinstance(parameter.get("name"), str) \
                    or parameter.get("in") not in ("path", "query", "header", "cookie"):
                raise Unavailable("invalid parameter")
            merged[(parameter["in"], parameter["name"])] = parameter     # operation level overrides
    groups: dict[str, dict] = {"path": {}, "query": {}, "headers": {}}
    required: dict[str, list[str]] = {"path": [], "query": [], "headers": []}
    for (where, name), parameter in sorted(merged.items()):
        needed = bool(parameter.get("required", False)) or where == "path"

        def drop(reason: str):
            if needed:
                raise Unavailable(f"required {where} parameter {name!r}: {reason}")
            notes.append(f"optional {where} parameter {name!r} dropped: {reason}")

        if where == "cookie":
            drop("cookie parameters are not supported")
            continue
        try:
            schema = _parameter_schema(schemas, parameter)
        except Unavailable as exc:
            drop(str(exc))
            continue
        if where == "path":
            if name not in variables:
                raise Unavailable(f"path parameter {name!r} is not in the path")
            if _primitive_type(schema) is None:
                raise Unavailable(f"path parameter {name!r} must be a primitive")
            if parameter.get("style", "simple") != "simple":
                raise Unavailable(f"path parameter {name!r} must use style simple")
            groups["path"][name] = schema
            required["path"].append(name)
        elif where == "query":
            if not QUERY_NAME.fullmatch(name):
                drop("the name is not supported")
                continue
            style = parameter.get("style", "form")
            explode = parameter.get("explode", style == "form")
            items = schema.get("items") if isinstance(schema, dict) else None
            is_array = isinstance(schema, dict) and (schema.get("type") == "array"
                                                    or (isinstance(schema.get("type"), list)
                                                        and "array" in schema["type"]))
            if style != "form" or explode is not True \
                    or (is_array and _primitive_type(items) is None) \
                    or (not is_array and _primitive_type(schema) is None):
                drop("only primitive or array-of-primitive parameters with style form, exploded, are supported")
                continue
            groups["query"][name] = schema
            if needed:
                required["query"].append(name)
        else:
            if not _header_allowed(name, forbidden):
                drop("this header cannot be set by a caller")
                continue
            if _primitive_type(schema) is None:
                drop("header parameters must be primitives")
                continue
            lower = name.lower()
            if any(existing.lower() == lower for existing in groups["headers"]):
                raise Unavailable(f"header parameter {name!r} is declared twice")
            groups["headers"][name] = schema
            if needed:
                required["headers"].append(name)
    missing = [v for v in variables if v not in groups["path"]]
    if missing:
        raise Unavailable(f"path variables without a parameter: {missing}")
    out = {}
    for where, properties in groups.items():
        if properties:
            member = {"type": "object", "additionalProperties": False, "properties": properties}
            if required[where]:
                member["required"] = sorted(required[where])
            out[where] = member
    return out


def _json_media(content: Any) -> Any:
    if not isinstance(content, dict):
        return None
    for media, value in sorted(content.items()):
        base = media.split(";", 1)[0].strip().lower()
        if base == "application/json" or (base.startswith("application/") and base.endswith("+json")):
            return value if isinstance(value, dict) else None
    return None


def _operation(document: dict, v30: bool, method: str, template: str, variables: tuple[str, ...],
               path_item: dict, operation: dict, forbidden: str | None) -> CapabilityDescriptor:
    schemas = _Schemas(document, v30)
    notes: list[str] = []
    members = _parameters(document, schemas, path_item, operation, variables, notes, forbidden)
    required = sorted(k for k, v in members.items() if v.get("required"))
    body_required = False
    if "requestBody" in operation:
        body = _deref(document, operation["requestBody"], "requestBodies")
        if not isinstance(body, dict):
            raise Unavailable("invalid request body")
        media = _json_media(body.get("content"))
        if media is None:
            if body.get("required", False):
                raise Unavailable("the request body needs a media type other than JSON")
            notes.append("optional non-JSON request body dropped")
        else:
            members["body"] = schemas.convert(media.get("schema", {}))
            body_required = bool(body.get("required", False))
    if body_required:
        required.append("body")
    root = {"type": "object", "additionalProperties": False, "properties": members}
    if required:
        root["required"] = sorted(required)
    root = schemas.finish(root)
    try:
        jsonschema.Draft202012Validator.check_schema(root)
    except jsonschema.SchemaError as exc:
        raise Unavailable("the operation's schema is not valid JSON Schema") from exc
    if len(canonical_json(root).encode()) > MAX_SCHEMA_BYTES:
        raise Unavailable("the operation's schema is too large")
    upper = method.upper()
    summary = _text(operation.get("summary"), 256)
    description = _text(operation.get("description"))
    text = (summary + ("\n\n" + description if description else "")).strip()[:MAX_DESCRIPTION]
    operation_id = operation.get("operationId")
    annotations = {
        "rest": {"method": upper, "path": template,
                 "operation_id": operation_id if isinstance(operation_id, str) and OPERATION_ID.fullmatch(operation_id)
                 else None,
                 "deprecated": operation.get("deprecated") is True,
                 "notes": notes},
        "readOnlyHint": upper in SAFE_METHODS,
    }
    return CapabilityDescriptor(f"{upper} {template}", text, root, None, annotations)


def operations(document: dict, forbidden_header: str | None = None) -> Discovered:
    """Every operation of a loaded document as a descriptor, the operations that are
    not exposed (with reasons), and the document's server URLs (never used)."""
    v30 = document["openapi"].startswith("3.0")
    found: list[Operation] = []
    unavailable: list[str] = []
    routes: dict[str, str] = {}
    paths = document.get("paths", {})
    count = 0
    for raw_path in sorted(paths):
        try:
            path_item = _deref(document, paths[raw_path], "pathItems")
            if not isinstance(path_item, dict):
                raise Unavailable("invalid path item")
            template, variables = canonical_template(raw_path)
        except Unavailable as exc:
            unavailable.append(f"{_text(raw_path, 200)}: {exc}")
            continue
        for method in METHODS:
            operation = path_item.get(method)
            if operation is None:
                continue
            count += 1
            if count > MAX_OPERATIONS:
                raise DocumentError(f"the document has more than {MAX_OPERATIONS} operations")
            label = f"{method.upper()} {template}"
            key = route_key(method.upper(), template)
            if key in routes:
                raise DocumentError(f"two operations have the same route: {routes[key]} and {label}")
            routes[key] = label
            try:
                if not isinstance(operation, dict):
                    raise Unavailable("invalid operation")
                descriptor = _operation(document, v30, method, template, variables, path_item, operation,
                                        forbidden_header)
            except Unavailable as exc:
                unavailable.append(f"{label}: {exc}")
                continue
            found.append(Operation(method.upper(), template, descriptor))
    _display_names(found)
    servers = [s.get("url") for s in document.get("servers", []) if isinstance(s, dict)
               and isinstance(s.get("url"), str)] if isinstance(document.get("servers"), list) else []
    return Discovered(found, unavailable, [_text(s, 512) for s in servers][:32])


def _slug(method: str, template: str) -> str:
    words = re.findall(r"[A-Za-z0-9]+", template)
    return "_".join([method.lower()] + words)


def _display_names(found: list[Operation]) -> None:
    """A unique, MCP-safe display name for every operation, stored with it (and so
    part of its revision): the ``operationId`` when it is safe and unique, otherwise a
    slug of the method and path; a hash suffix resolves any remaining clash. Display
    names are never parsed back."""
    wanted: dict[int, str] = {}
    ids = [op.descriptor.annotations["rest"]["operation_id"] for op in found]
    for index, op in enumerate(found):
        candidate = ids[index] if ids[index] and ids.count(ids[index]) == 1 else _slug(op.method, op.template)
        wanted[index] = candidate[:48]
    counts: dict[str, int] = {}
    for name in wanted.values():
        counts[name] = counts.get(name, 0) + 1
    taken = set()
    for index, op in enumerate(found):
        name = wanted[index]
        if counts[name] > 1 or name in taken or len(name) > 40:
            digest = hashlib.sha256(op.descriptor.name.encode()).hexdigest()[:8]
            name = f"{name[:39]}_{digest}"
        taken.add(name)
        op.descriptor.annotations["rest"]["display"] = name
