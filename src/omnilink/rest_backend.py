"""The REST back-end adapter (4c-1): registered REST APIs behind the neutral contract.

**Registration.** A REST API is an upstream with protocol ``rest``, registered by an
administrator (the configuration file's ``apis[]`` or the management API with
``transport: "rest"``). Its destination is:

- ``base_url``: where **every call goes**. The document's ``servers`` (and server
  variables) are untrusted: they are reported at discovery and never used to route,
  so no URL in a document can make OmniLink connect anywhere else, or send the
  credential anywhere else;
- the OpenAPI document: ``openapi_url`` (same origin as ``base_url``, fetched like
  any call) or ``openapi_file`` (an absolute path on the OmniLink host).

A credential (``credential``, read at use time) is sent to that origin only; the
caller's own credentials are never forwarded. ``allow_private`` approves private
addresses as for MCP and A2A. All of these are material: any change is a new
upstream revision, which suspends the grants bound to it.

**Pinned resolution** (the owner's decision; closes the Phase 2b DNS
check-to-connect gap for REST). Each connection resolves the host once, checks
every address (``upstream.checked_addresses``), and then connects to the first
checked address: the HTTP stack never resolves the name itself, so a DNS answer
that changes between the check and the connection cannot redirect the call. TLS
still verifies the certificate against, and sends SNI for, the registered host
name. There are no redirects, no proxies from the environment and no connection
reuse between calls.

**Calls** (``Mode.UNARY``). The capability name is ``<METHOD> <template>``
(``rest_openapi``); the arguments were validated by the core against the input
schema. Path values are percent-encoded as single segments (``/``, ``.`` and
``..`` cannot escape the template); query values are form-encoded (arrays
exploded); header values must be single-line text and can never replace the
credential header; the JSON body is sent as ``application/json``.

**Results.** A 2xx response completes with ``{"status", "media_type", "headers",
...}`` and one of ``json`` (strict JSON), ``text`` (textual media types, UTF-8) or
``binary`` (base64), within ``MAX_RESPONSE_BYTES``; responses are not
schema-validated (the owner's decision). Any other status fails with protocol
status ``rest/<status>``; the upstream's error body is not passed on, as for MCP
tool errors.

Outcomes: a refused destination, a missing credential, a header value that cannot
be sent, or a connection that was never made is ``NotSent``. Anything after the
request may have been sent (a timeout, a broken connection, an oversized response)
is left to the dispatcher, which records it as uncertain; it is never retried
automatically.
"""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import logging
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

import httpcore
import httpx

from .capabilities import NAMESPACE
from .core.adapter import (Adapter, CancelResult, ContractError, Features, Mode, NotSent, ProtocolStatus, Request,
                           Result, Target, strict_loads)
from .core.model import CapabilityDescriptor, canonical_json
from .rest_openapi import (DocumentError, MAX_DOCUMENT_BYTES, Unavailable, canonical_template, load_document,
                           operations)
from .tls import UpstreamTLS, parse_upstream_tls
from .upstream import parse_entry_allow_private, private_networks  # noqa: F401
from .upstream import (Credential, CredentialUnavailable, PinnedTransport, ResponseTooLarge,  # noqa: F401
                       UpstreamError, _PinnedBackend, check_url_syntax, checked_addresses, credential_headers)

_log = logging.getLogger("omnilink.rest")

PROTOCOL = "rest"
MAX_RESPONSE_BYTES = 4 << 20
TIMEOUT = httpx.Timeout(30.0, connect=10.0)
RESPONSE_HEADERS = ("etag", "last-modified", "location", "retry-after", "content-language")
_TEXTUAL = re.compile(r"text/.+|application/(xml|.+\+xml|javascript|x-www-form-urlencoded|yaml|x-yaml)")
_JSON = re.compile(r"application/(json|.+\+json)")
_HEADER_VALUE = re.compile(r"[\x20-\x7e\t]{0,1024}")


class APIConfigError(ValueError):
    pass


# -- registration ---------------------------------------------------------------------------------------

def _origin(url: str) -> tuple[str, str, int]:
    scheme, host, port = check_url_syntax(url)
    return scheme, host.lower(), port


def parse_api(entry: Any) -> tuple[str, dict, str | None, dict]:
    """One ``apis[]`` entry (or management API body), validated, as
    ``(namespace, destination, credential_ref, flags)``."""
    if not isinstance(entry, dict):
        raise APIConfigError("each API must be an object")
    allowed = {"namespace", "base_url", "openapi_url", "openapi_file", "credential", "allow_private", "tls"}
    if set(entry) - allowed:
        raise APIConfigError("unknown API fields; allowed: " + ", ".join(sorted(allowed)))
    namespace = entry.get("namespace")
    if not isinstance(namespace, str) or not NAMESPACE.fullmatch(namespace):
        raise APIConfigError("API namespace must match [a-z][a-z0-9-]{0,23}")
    base_url = entry.get("base_url")
    if not isinstance(base_url, str):
        raise APIConfigError("an API needs a base_url")
    try:
        check_url_syntax(base_url)
    except UpstreamError as exc:
        raise APIConfigError(str(exc)) from exc
    parts = urlsplit(base_url)
    if parts.query or parts.fragment or "?" in base_url or "#" in base_url:
        raise APIConfigError("base_url must not have a query or fragment")
    if parts.path not in ("", "/"):
        try:
            canonical, variables = canonical_template(parts.path.rstrip("/") or "/")
        except Unavailable as exc:
            raise APIConfigError(f"base_url path: {exc}") from exc
        if variables or canonical != parts.path.rstrip("/"):
            raise APIConfigError("base_url path must be canonical and have no template variables")
    destination = {"transport": "rest", "base_url": base_url.rstrip("/")}
    url, file = entry.get("openapi_url"), entry.get("openapi_file")
    if (url is None) == (file is None):
        raise APIConfigError("an API needs exactly one of openapi_url or openapi_file")
    if url is not None:
        try:
            if not isinstance(url, str) or _origin(url) != _origin(base_url):
                raise APIConfigError("openapi_url must be a URL with the same origin as base_url")
        except UpstreamError as exc:
            raise APIConfigError(str(exc)) from exc
        destination["openapi_url"] = url
    else:
        if not isinstance(file, str) or not Path(file).is_absolute() or "\0" in file:
            raise APIConfigError("openapi_file must be an absolute path")
        destination["openapi_file"] = file
    credential_ref = None
    if "credential" in entry:
        try:
            Credential.parse(entry["credential"]).require_own(namespace)
        except UpstreamError as exc:
            raise APIConfigError(str(exc)) from exc
        credential_ref = canonical_json(entry["credential"])
    flags: dict = {}
    parse_entry_allow_private(entry, flags, APIConfigError)
    parse_upstream_tls(entry, flags, APIConfigError)
    return namespace, destination, credential_ref, flags


# -- HTTP: pinned and bounded ---------------------------------------------------------------------------

async def pinned_client(target: Target, url: str, limit: int) -> httpx.AsyncClient:
    """A client for one call to ``url``: resolved and checked once, pinned to the
    checked address. Raises UpstreamError before any connection."""
    scheme, host, port = _origin(url)
    addresses = await checked_addresses(url, private_networks(target.flags))
    headers = {"User-Agent": "OmniLink"}
    # Read now, after the destination check and before any connection: from a variable,
    # a file or the vault (phase 5). Raises CredentialUnavailable or UpstreamError.
    headers.update(await credential_headers(target.credential_ref, target.namespace))
    context = UpstreamTLS.from_flags(target.flags).context() if scheme == "https" else None
    return httpx.AsyncClient(transport=PinnedTransport(host, port, addresses[0], limit, ssl_context=context),
                             headers=headers,
                             timeout=TIMEOUT, follow_redirects=False, trust_env=False)


def _credential_header(target: Target) -> str | None:
    if not target.credential_ref:
        return None
    return Credential.parse(json.loads(target.credential_ref)).header.lower()


# -- requests -----------------------------------------------------------------------------------------------

def _scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return canonical_json(value)
    if isinstance(value, str):
        return value
    raise ContractError("a parameter value must be a primitive")


def build_request(target: Target, arguments: dict) -> tuple[str, str, list, dict, bytes | None]:
    """``(method, url, query, headers, body)`` for one call; raises ContractError for
    arguments that cannot be sent (never after anything was sent)."""
    method, _, template = target.name.partition(" ")
    canonical, variables = canonical_template(template)
    if canonical != template or method not in ("GET", "PUT", "POST", "DELETE", "OPTIONS", "HEAD", "PATCH"):
        raise ContractError("not a REST operation")
    if not isinstance(arguments, dict):
        raise ContractError("arguments must be an object")
    path_values = arguments.get("path", {}) or {}
    path = template
    for name in variables:
        if name not in path_values or path_values[name] is None:
            raise ContractError("a path parameter is missing")
        text = _scalar(path_values[name])
        if text in ("", ".", ".."):
            raise ContractError("a path parameter cannot be empty, '.' or '..'")
        path = path.replace("{" + name + "}", quote(text, safe=""), 1)
    query = []
    for name, value in sorted((arguments.get("query") or {}).items()):
        if value is None:
            continue
        for item in (value if isinstance(value, list) else [value]):
            if item is not None:
                query.append((name, _scalar(item)))
    headers = {}
    forbidden = _credential_header(target)
    for name, value in sorted((arguments.get("headers") or {}).items()):
        if value is None:
            continue
        if forbidden is not None and name.lower() == forbidden:
            raise ContractError("a header parameter cannot replace the credential header")
        text = _scalar(value)
        if not _HEADER_VALUE.fullmatch(text):
            raise ContractError("a header value must be single-line printable text")
        headers[name] = text
    body = None
    if "body" in arguments:
        body = canonical_json(arguments["body"]).encode()
        headers["Content-Type"] = "application/json"
    headers["Accept"] = "application/json, */*;q=0.5"
    return method, target.destination["base_url"] + path, query, headers, body


def _media_type(response: httpx.Response) -> str | None:
    value = response.headers.get("content-type")
    if not value:
        return None
    media = value.split(";", 1)[0].strip().lower()
    return media if re.fullmatch(r"[a-z0-9!#$&^_.+-]{1,64}/[a-z0-9!#$&^_.+-]{1,64}", media) else None


def response_value(response: httpx.Response, body: bytes) -> dict:
    media = _media_type(response)
    value: dict[str, Any] = {"status": response.status_code, "media_type": media,
                             "headers": {h: response.headers[h][:1024] for h in RESPONSE_HEADERS
                                         if h in response.headers}}
    if not body:
        return value
    charset = response.charset_encoding or "utf-8"
    if media is not None and _JSON.fullmatch(media):
        try:
            value["json"] = strict_loads(body.decode("utf-8"))
            return value
        except (UnicodeDecodeError, ContractError):
            pass
    if media is None or _TEXTUAL.fullmatch(media) or _JSON.fullmatch(media):
        try:
            value["text"] = body.decode(charset)
            return value
        except (UnicodeDecodeError, LookupError):
            pass
    value["binary"] = {"size": len(body), "base64": base64.b64encode(body).decode()}
    return value


# -- the adapter --------------------------------------------------------------------------------------------

class RESTAdapter(Adapter):
    protocol = PROTOCOL

    def __init__(self):
        self._calls: dict[str, dict] = {}          # request ID -> how far the call got

    def features(self, target: Target) -> Features:
        # HTTP's method semantics are a convention an upstream may not follow, so no
        # operation is declared idempotent: an explicit retry needs proof it was not sent.
        return Features(frozenset({Mode.UNARY}))

    async def _document(self, target: Target) -> bytes:
        destination = target.destination
        if "openapi_file" in destination:
            try:
                with open(destination["openapi_file"], "rb") as handle:
                    body = handle.read(MAX_DOCUMENT_BYTES + 1)
            except OSError as exc:
                raise DocumentError("the OpenAPI file cannot be read") from exc
            return body
        async with await pinned_client(target, destination["openapi_url"], MAX_DOCUMENT_BYTES) as client:
            try:
                response = await client.get(destination["openapi_url"],
                                            headers={"Accept": "application/json, application/yaml;q=0.9"})
            except ResponseTooLarge as exc:
                raise DocumentError("the document is too large") from exc
            if response.status_code != 200:
                raise DocumentError(f"the document could not be fetched (HTTP {response.status_code})")
            return response.content

    async def discover(self, target: Target) -> list[CapabilityDescriptor]:
        """The operations of the API's document. Raises (DocumentError, UpstreamError)
        when the document cannot be read or used at all."""
        document = load_document(await self._document(target))
        found = operations(document, forbidden_header=_credential_header(target))
        for problem in found.unavailable:
            _log.warning("REST %s: not exposed: %s", target.namespace, problem)
        base = target.destination["base_url"]
        for server in found.servers:
            if server.rstrip("/") != base:
                _log.warning("REST %s: the document lists server %r; calls go only to the registered base URL",
                             target.namespace, server)
        return [op.descriptor for op in found.operations]

    async def unary(self, request: Request) -> Result:
        target = request.target
        try:
            method, url, query, headers, body = build_request(target, request.arguments)
        except (ContractError, Unavailable) as exc:
            raise NotSent(ProtocolStatus(PROTOCOL, "invalid_request")) from exc
        report = {"stage": "connecting"}
        self._calls[request.request_id] = report

        async def trace(name: str, info: dict) -> None:
            if name.endswith("send_request_headers.started"):
                report["stage"] = "sent"

        try:
            try:
                client = await pinned_client(target, url, MAX_RESPONSE_BYTES)
            except CredentialUnavailable as exc:
                raise NotSent(ProtocolStatus(PROTOCOL, "credential_unavailable")) from exc
            except UpstreamError as exc:
                raise NotSent(ProtocolStatus(PROTOCOL, "upstream_unavailable")) from exc
            async with client:
                try:
                    response = await client.request(method, url, params=query, headers=headers, content=body,
                                                    extensions={"trace": trace})
                except httpx.ConnectError as exc:
                    if report["stage"] != "sent":
                        raise NotSent(ProtocolStatus(PROTOCOL, "upstream_unavailable")) from exc
                    raise
            content = response.content
        except asyncio.CancelledError:
            # The report stays for cancel(), which reads and removes it.
            raise
        except BaseException:
            self._calls.pop(request.request_id, None)
            raise
        self._calls.pop(request.request_id, None)
        if not 200 <= response.status_code < 300:
            return Result.failed(ProtocolStatus(PROTOCOL, str(response.status_code)))
        return Result.completed(response_value(response, content))

    async def cancel(self, target: Target, request_id: str, upstream_ref: str | None = None) -> CancelResult:
        """HTTP has no cancellation: a call cancelled before its request was sent did
        nothing (CONFIRMED); after that the upstream may have acted (UNCONFIRMED)."""
        report = self._calls.pop(request_id, None)
        if report is None:
            return CancelResult.UNSUPPORTED
        return CancelResult.UNCONFIRMED if report["stage"] == "sent" else CancelResult.CONFIRMED
