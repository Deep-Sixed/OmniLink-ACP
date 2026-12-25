"""The native REST front end (4c-2): clients call registered REST APIs through OmniLink.

Each registered API is offered at ``/rest/<namespace>/<path>`` on the data-plane
listeners (the static-token listener and, with OAuth, the OAuth listener). A request
is matched to **one** of the API's operations, authorized, validated and sent
through the core, exactly as the MCP front end's REST tools are: the dispatcher's
audited authorization, input validation, send boundary, deadline and output checks
all apply, and the REST adapter (4c-1) makes the call to the registered base URL
only, pinned.

**Authentication.** A bearer credential: a client token on the static listener, an
OAuth access token for the ``<issuer>/rest`` audience with the ``rest`` scope on the
OAuth listener. Anything else is ``401``. The credential is checked again inside the
send boundary and before the response is released.

**Matching.** The request path is canonicalized with the same rules as operation
templates (printable ASCII, normalized percent-encoding, no empty, ``.`` or ``..``
segments) and matched against **every** current operation of the API with the
request's method, the most specific first (fewest variables, then most literal
characters, then the capability ID). The match is made before authorization, and a
caller without the matched operation's grant gets ``404``: a request is never
re-routed to a less specific operation the caller happens to hold, because the
upstream would route the same path to the operation it was denied. Unknown APIs,
unknown routes and operations the caller may not call all answer the same ``404``.

**Arguments.** Built only from what the operation declares:

- path variables from the matched segments (percent-decoded);
- query parameters from the query string (repeated names only for arrays; an
  undeclared name is refused by validation);
- header parameters from the declared header names only; no other request header
  (``Authorization``, cookies, forwarding headers) ever reaches the upstream;
- the body, as strict JSON, only with an ``application/json`` (or ``+json``) content
  type and only for an operation that declares one.

Values are converted to the declared primitive type (integer, number, boolean) and
the whole is validated against the operation's input schema; a mismatch is ``400``
and nothing is sent.

**Responses.** A 2xx upstream response is returned with its status, media type,
body and the allowlisted headers (``etag``, ``last-modified``, ``location``,
``retry-after``, ``content-language``); nothing else from the upstream's headers.
Any other upstream status is returned as that status with a short JSON error
naming it (the upstream's body is not passed on). A call that was not sent is
``502``; an uncertain outcome is ``502`` with a body saying so; a request body over
``MAX_BODY`` is ``413``.
"""
from __future__ import annotations

import asyncio
import base64
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, unquote

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from .a2a_front import Authenticate, Caller, _bearer
from .capabilities import NAMESPACE
from .core.adapter import ContractError, Status, strict_loads
from .core.dispatch import Denied, validate_against
from .core.model import Capability, canonical_json
from .front import credential_current
from .rest_openapi import _PCHAR, _UNRESERVED

PREFIX = "/rest"
MAX_BODY = 1 << 20
MAX_QUERY_FIELDS = 256
METHODS = ["GET", "PUT", "POST", "DELETE", "OPTIONS", "HEAD", "PATCH"]
_JSON = re.compile(r"application/(json|.+\+json)")
_INTEGER = re.compile(r"-?(0|[1-9][0-9]{0,17})")
_NUMBER = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?")

NOT_FOUND = "not found"


class BadPath(ValueError):
    pass


def canonical_path(raw: str) -> str:
    """A request path in the canonical form operation templates use; raises BadPath."""
    if not raw.startswith("/") or len(raw) > 2048 or any(ord(c) < 0x21 or ord(c) > 0x7e for c in raw):
        raise BadPath("invalid path")
    segments = raw[1:].split("/")
    out = []
    for index, segment in enumerate(segments):
        if segment == "" and index != len(segments) - 1:
            raise BadPath("empty segment")
        canonical = []
        i = 0
        while i < len(segment):
            c = segment[i]
            if c == "%":
                hex_ = segment[i + 1:i + 3]
                if len(hex_) != 2 or not all(h in "0123456789abcdefABCDEF" for h in hex_):
                    raise BadPath("invalid percent-encoding")
                char = chr(int(hex_, 16))
                canonical.append(char if _UNRESERVED.fullmatch(char) else "%" + hex_.upper())
                i += 3
            elif _PCHAR.fullmatch(c):
                canonical.append(c)
                i += 1
            else:
                raise BadPath("invalid character")
        text = "".join(canonical)
        if unquote(text) in (".", ".."):
            raise BadPath("dot segment")
        out.append(text)
    return "/" + "/".join(out)


@dataclass(frozen=True)
class _Route:
    capability: Capability
    pattern: re.Pattern
    variables: tuple[str, ...]
    key: tuple


def _route(capability: Capability) -> _Route | None:
    method, _, template = capability.name.partition(" ")
    if not template.startswith("/"):
        return None
    variables = re.findall(r"\{([^}]+)\}", template)
    literal = re.sub(r"\{[^}]+\}", "", template)
    pieces = re.split(r"(\{[^}]+\})", template)
    regex = "".join("([^/]+?)" if p.startswith("{") else re.escape(p) for p in pieces)
    return _Route(capability, re.compile(regex), tuple(variables),
                  (len(variables), -len(literal), capability.capability_id))


def match(capabilities: list[Capability], namespace: str, method: str, path: str) -> tuple[Capability, dict] | None:
    """The most specific current operation of ``namespace`` for this method and
    canonical path, with its path values (decoded); None if none matches."""
    prefix = f"rest:{namespace}/{method} "
    routes = [r for c in capabilities if c.capability_id.startswith(prefix) and (r := _route(c)) is not None]
    for route in sorted(routes, key=lambda r: r.key):
        found = route.pattern.fullmatch(path)
        if found:
            return route.capability, {n: unquote(v) for n, v in zip(route.variables, found.groups())}
    return None


# -- arguments --------------------------------------------------------------------------------------------------

def _resolve(schema: Any, root: dict) -> Any:
    for _ in range(8):
        if isinstance(schema, dict) and isinstance(schema.get("$ref"), str) and schema["$ref"].startswith("#/$defs/"):
            schema = root.get("$defs", {}).get(schema["$ref"][len("#/$defs/"):])
        else:
            break
    return schema


def _coerce(text: str, schema: Any, root: dict) -> Any:
    """A request string as the declared primitive type; unchanged when it cannot be
    converted (validation then refuses it)."""
    schema = _resolve(schema, root)
    kinds = schema.get("type") if isinstance(schema, dict) else None
    kinds = [kinds] if isinstance(kinds, str) else list(kinds or [])
    if "integer" in kinds and _INTEGER.fullmatch(text):
        return int(text)
    if "number" in kinds and _NUMBER.fullmatch(text):
        value = float(text)
        return int(value) if value.is_integer() and "." not in text and "e" not in text.lower() else value
    if "boolean" in kinds and text in ("true", "false"):
        return text == "true"
    return text


class BadRequest(ValueError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def arguments(capability: Capability, values: dict, query: str, headers, body: bytes,
              content_type: str | None) -> dict:
    schema = capability.input_schema or {}
    members = schema.get("properties", {})
    args: dict[str, Any] = {}
    if values:
        declared = members.get("path", {}).get("properties", {})
        args["path"] = {n: _coerce(v, declared.get(n), schema) for n, v in values.items()}
    if query:
        try:
            pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=True, max_num_fields=MAX_QUERY_FIELDS)
        except ValueError as exc:
            raise BadRequest(400, "invalid query string") from exc
        declared = members.get("query", {}).get("properties", {})
        grouped: dict[str, list[str]] = {}
        for name, value in pairs:
            grouped.setdefault(name, []).append(value)
        out = {}
        for name, items in grouped.items():
            spec = _resolve(declared.get(name), schema)
            if isinstance(spec, dict) and ("array" == spec.get("type") or "array" in (spec.get("type") or [])):
                out[name] = [_coerce(v, spec.get("items"), schema) for v in items]
            elif len(items) > 1:
                raise BadRequest(400, f"query parameter {name!r} is repeated")
            else:
                out[name] = _coerce(items[0], spec, schema)
        args["query"] = out
    declared = members.get("headers", {}).get("properties", {})
    found = {n: _coerce(headers[n], spec, schema) for n, spec in declared.items() if n in headers}
    if found:
        args["headers"] = found
    if body:
        if "body" not in members:
            raise BadRequest(400, "this operation takes no request body")
        media = (content_type or "").split(";", 1)[0].strip().lower()
        if not _JSON.fullmatch(media):
            raise BadRequest(415, "the request body must be application/json")
        try:
            args["body"] = strict_loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ContractError) as exc:
            raise BadRequest(400, "the request body is not valid JSON") from exc
    return args


# -- responses --------------------------------------------------------------------------------------------------

def _error(status: int, message: str, **headers) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status, headers=headers or None)


def response_of(result, method: str) -> Response:
    if result.status == Status.COMPLETED:
        value = result.value or {}
        status = value.get("status") if isinstance(value.get("status"), int) else 200
        headers = {k: v for k, v in (value.get("headers") or {}).items() if isinstance(v, str)}
        headers["X-Content-Type-Options"] = "nosniff"
        media = value.get("media_type")
        if "json" in value:
            content, media = json.dumps(value["json"], ensure_ascii=False).encode(), media or "application/json"
        elif "text" in value:
            content = value["text"].encode()
            media = f"{media or 'text/plain'}; charset=utf-8"
        elif "binary" in value:
            content = base64.b64decode(value["binary"]["base64"])
            media = media or "application/octet-stream"
        else:
            content = b""
        if method == "HEAD" or status in (204, 304):
            content = b""
        return Response(content, status_code=status, headers=headers, media_type=media if content else None)
    error = result.error
    if result.status == Status.FAILED and error is not None and error.protocol == "rest" and error.code.isdigit() \
            and 300 <= int(error.code) <= 599:
        return _error(int(error.code), f"the upstream returned HTTP {error.code}")
    if result.status == Status.FAILED and result.reason == "not_sent":
        if error is not None and error.code == "invalid_request":
            return _error(400, "the request cannot be sent to the upstream")
        return _error(502, "the upstream is unavailable; the request was not sent")
    if result.status == Status.UNCERTAIN:
        return _error(502, "the upstream's outcome is unknown: it may or may not have acted")
    return _error(502, "the upstream call failed")


# -- routes -------------------------------------------------------------------------------------------------------

def routes(runtime: Any, authenticate: Authenticate, *, challenge: str = "Bearer") -> list[Route]:
    """The REST proxy routes for one data-plane listener. ``authenticate(token)``
    returns the caller (principal and credential claims) or None."""

    async def endpoint(request: Request) -> Response:
        namespace = request.path_params.get("namespace", "")
        if not runtime.state.ready:
            return _error(503, "the gateway configuration is not available")
        token = _bearer(request)
        caller: Caller | None = await authenticate(token) if token else None
        if caller is None or not runtime.state.ready:
            return _error(401, "unauthorized", **{"WWW-Authenticate": challenge})
        if not NAMESPACE.fullmatch(namespace):
            return _error(404, NOT_FOUND)
        raw = request.scope.get("raw_path", request.url.path.encode()).decode("latin-1")
        suffix = raw.split("?", 1)[0][len(PREFIX) + 1 + len(namespace):] or "/"
        try:
            path = canonical_path(suffix)
        except BadPath:
            return _error(404, NOT_FOUND)
        method = request.method.upper()
        capabilities = await asyncio.to_thread(runtime.registry.all_current_capabilities)
        found = match(capabilities, namespace, method, path)
        if found is None:
            return _error(404, NOT_FOUND)
        capability, values = found
        decision = await asyncio.to_thread(runtime.evaluator.decide, caller.principal, capability.capability_id)
        if not decision.allowed:
            return _error(404, NOT_FOUND)          # the operation does not exist for this caller
        length = request.headers.get("content-length")
        if length is not None and (not length.isdigit() or int(length) > MAX_BODY):
            return _error(413, "request too large")
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_BODY:
                return _error(413, "request too large")
        try:
            args = arguments(capability, values, request.url.query, request.headers, body,
                             request.headers.get("content-type"))
            validate_against(canonical_json(capability.input_schema), canonical_json(args), "arguments")
        except BadRequest as exc:
            return _error(exc.status, exc.message)
        except Denied:
            return _error(400, "the request does not match the operation's parameters or body")
        principal, claims, state = caller.principal, caller.claims, runtime.state

        def at_send(conn) -> str | None:
            if not state.ready:
                return "configuration not available"
            if not credential_current(conn, principal, claims):
                return "credential changed"
            return None

        def still() -> bool:
            with runtime.store.snapshot() as conn:
                return credential_current(conn, principal, claims)

        try:
            result = await runtime.dispatcher.call(principal, capability.capability_id, args, check=at_send)
        except Denied as exc:
            if exc.busy:
                return _error(503, "the gateway is busy; retry later", **{"Retry-After": "1"})
            if "do not match" in exc.reason:
                return _error(400, "the request does not match the operation's parameters or body")
            return _error(404, NOT_FOUND)
        if not runtime.state.ready or not await asyncio.to_thread(still):
            return _error(401, "unauthorized", **{"WWW-Authenticate": challenge})
        return response_of(result, method)

    return [Route(PREFIX + "/{namespace}", endpoint, methods=METHODS),
            Route(PREFIX + "/{namespace}/{path:path}", endpoint, methods=METHODS)]
