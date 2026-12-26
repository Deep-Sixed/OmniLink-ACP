"""OAuth Client ID Metadata Documents: a client whose ``client_id`` is an https URL,
the address of a JSON document describing it, instead of an ID from dynamic client
registration (draft-ietf-oauth-client-id-metadata-document; the MCP authorization
specification's preferred registration since 2025-11-25).

OmniLink fetches a document only from a host the operator lists
(``--oauth-client-metadata-host``), so the operator chooses whose documents it
trusts, and no request goes anywhere else. A document's redirect URIs are then
trusted for that client alone: they need not be on ``--oauth-redirect-host`` or
``--oauth-redirect-uri``, which apply to clients from dynamic registration.

What a document must be:
- At its ``client_id``: an https URL on a listed host, with a path, and no query,
  fragment, credentials or port; at most ``MAX_URL`` characters.
- Fetched with GET, no redirect and no environment proxy, within ``FETCH_SECONDS`` in all, at most
  ``MAX_DOCUMENT_BYTES``, answering 200 with a JSON object.
- Its ``client_id`` exactly the URL it was fetched from.
- A public client: no ``client_secret``, and ``token_endpoint_auth_method`` absent or
  ``none``.
- ``redirect_uris``: one or more, each https on a DNS host name, or http on loopback,
  with no credentials or fragment.
- ``grant_types`` and ``response_types``, if given, within authorization code and
  refresh token, and ``code``.

A fetched document is used for ``CACHE_SECONDS``; one that cannot be fetched or is
invalid makes the client unknown (no stale copy is used).

Anyone who can reach the OAuth listener can name a URL on a listed host, so fetches (and
the audit records of refused documents) are limited to ``MAX_FETCHES`` per
``BUDGET_SECONDS``. Clients OmniLink already keeps have a budget of their own, so
strangers' URLs cannot use up theirs.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import time
from urllib.parse import urlsplit

import httpx

MAX_URL = 512
MAX_DOCUMENT_BYTES = 5 * 1024
FETCH_SECONDS = 5.0
CACHE_SECONDS = 300
MAX_CACHED = 64
MAX_FETCHES = 20
BUDGET_SECONDS = 60
GRANT_TYPES = frozenset({"authorization_code", "refresh_token"})
RESPONSE_TYPES = frozenset({"code"})
# The fields kept from a document; anything else in it is ignored.
KEPT = ("client_name", "client_uri", "logo_uri")

_log = logging.getLogger("omnilink.oauth")
_DNS_NAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+")


class ClientMetadataError(ValueError):
    """The document cannot describe this client; the message names why (never its content)."""


def is_metadata_url(client_id: str, hosts: tuple[str, ...]) -> bool:
    """Whether ``client_id`` is a metadata document URL OmniLink may fetch."""
    if not hosts or not isinstance(client_id, str) or len(client_id) > MAX_URL:
        return False
    try:
        parts = urlsplit(client_id)
        port = parts.port
    except ValueError:
        return False
    return (parts.scheme == "https" and (parts.hostname or "") in hosts and parts.netloc == parts.hostname
            and port is None and parts.path not in ("", "/") and not parts.query and not parts.fragment
            and "/./" not in parts.path + "/" and "/../" not in parts.path + "/")


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _redirect_ok(uri: object) -> bool:
    if not isinstance(uri, str) or len(uri) > 2048:
        return False
    try:
        parts = urlsplit(uri)
    except ValueError:
        return False
    host = (parts.hostname or "").lower()
    if parts.username or parts.password or parts.fragment:
        return False
    if parts.scheme == "http":
        return _loopback(host)
    return parts.scheme == "https" and bool(_DNS_NAME.fullmatch(host))


def client_metadata(url: str, raw: bytes, scope: str) -> dict:
    """The OAuth client metadata OmniLink keeps for the document ``raw`` fetched from
    ``url``: a public client, limited to ``scope``."""
    try:
        document = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ClientMetadataError("the document is not JSON") from exc
    if not isinstance(document, dict):
        raise ClientMetadataError("the document is not a JSON object")
    if document.get("client_id") != url:
        raise ClientMetadataError("the document's client_id is not the URL it was fetched from")
    if "client_secret" in document or "client_secret_expires_at" in document:
        raise ClientMetadataError("a metadata document must not carry a client secret")
    if document.get("token_endpoint_auth_method", "none") != "none":
        raise ClientMetadataError("only public clients are supported: token_endpoint_auth_method must be none")
    uris = document.get("redirect_uris")
    if not isinstance(uris, list) or not uris or len(uris) > 20 or not all(_redirect_ok(u) for u in uris):
        raise ClientMetadataError("redirect_uris must be 1 to 20 https URIs on DNS host names, or http on "
                                  "loopback, with no credentials or fragment")
    grants = document.get("grant_types", ["authorization_code", "refresh_token"])
    responses = document.get("response_types", ["code"])
    if (not isinstance(grants, list) or not set(grants) <= GRANT_TYPES or "authorization_code" not in grants
            or not isinstance(responses, list) or set(responses) != RESPONSE_TYPES):
        raise ClientMetadataError("grant_types must be authorization_code (and refresh_token), "
                                  "and response_types code")
    metadata = {"client_id": url, "redirect_uris": uris, "grant_types": grants, "response_types": responses,
                "token_endpoint_auth_method": "none", "scope": scope}
    for key in KEPT:
        if isinstance(document.get(key), str) and len(document[key]) <= 512:
            metadata[key] = document[key]
    return metadata


async def fetch_document(url: str, transport: httpx.AsyncBaseTransport | None = None) -> bytes:
    """GET ``url`` with no redirect and a size and total time limit (``transport``: tests)."""
    try:
        # httpx's timeout is per read, which a slow answer can stretch: the deadline is for all of it.
        async with asyncio.timeout(FETCH_SECONDS), httpx.AsyncClient(
                follow_redirects=False, trust_env=False, timeout=FETCH_SECONDS, transport=transport) as http:
            async with http.stream("GET", url, headers={"Accept": "application/json"}) as response:
                if response.status_code != 200:
                    raise ClientMetadataError(f"the document answered HTTP {response.status_code}")
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body += chunk
                    if len(body) > MAX_DOCUMENT_BYTES:
                        raise ClientMetadataError(f"the document is larger than {MAX_DOCUMENT_BYTES} bytes")
                return bytes(body)
    except (httpx.HTTPError, TimeoutError) as exc:
        raise ClientMetadataError(f"the document could not be fetched ({type(exc).__name__})") from exc


class FetchBudget:
    """At most ``MAX_FETCHES`` fetches per ``BUDGET_SECONDS``."""

    def __init__(self) -> None:
        self._ends = 0.0
        self._used = 0

    def take(self) -> bool:
        now = time.monotonic()
        if now >= self._ends:
            self._ends, self._used = now + BUDGET_SECONDS, 0
        self._used += 1
        if self._used == MAX_FETCHES + 1:            # once per period, however many are refused
            _log.warning("Too many OAuth client metadata documents asked for; refusing more for now")
        return self._used <= MAX_FETCHES


class DocumentCache:
    """Fetched clients for ``CACHE_SECONDS``, at most ``MAX_CACHED``."""

    def __init__(self) -> None:
        self._entries: dict[str, tuple[float, dict]] = {}

    def get(self, url: str) -> dict | None:
        entry = self._entries.get(url)
        if entry is None or entry[0] <= time.monotonic():
            self._entries.pop(url, None)
            return None
        return entry[1]

    def put(self, url: str, metadata: dict) -> None:
        if len(self._entries) >= MAX_CACHED:
            self._entries.pop(min(self._entries, key=lambda k: self._entries[k][0]))
        self._entries[url] = (time.monotonic() + CACHE_SECONDS, metadata)
