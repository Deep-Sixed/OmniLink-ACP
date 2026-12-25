"""TLS on OmniLink's listeners and to its upstreams (5c-2).

**Listeners.** The operator gives one certificate chain and key (``--tls-cert``,
``--tls-key``); every listener then serves TLS 1.3 only: the data listener, the
management API, the OAuth listener and the gRPC front end. Both files are read once,
at start: rotating them is a restart. The key must be a regular file owned by the
user OmniLink runs as and not readable by anyone else, or OmniLink does not start.
Without the pair, listeners stay plaintext, and every listener binds loopback only in
either case; serving anywhere else waits for the owner's deployment decision.

**Upstreams.** Every outbound TLS connection (MCP over HTTP, A2A, REST, gRPC)
verifies the registered host name, with no switch to turn that off, and accepts TLS
1.2 with ECDHE and AEAD ciphers, or TLS 1.3. An upstream's optional ``tls`` object
changes three things for that upstream only:

- ``ca_file``: the CA certificates it is verified against, *instead of* the default
  trust store (never in addition to it);
- ``client_cert`` and ``client_key``: a client certificate for mutual TLS (both or
  neither; the key held like the listener key);
- ``min_version``: ``"1.2"`` (the default) or ``"1.3"``.

These files are read when a connection is made, so replacing them takes effect on the
next connection; a missing or exposed key refuses the connection before anything is
sent.
"""
from __future__ import annotations

import os
import ssl
import stat
from dataclasses import dataclass
from pathlib import Path

from .upstream import UpstreamError

# ECDHE key exchange with AEAD ciphers only, for TLS 1.2; TLS 1.3 suites are all AEAD.
TLS12_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20"
VERSIONS = {"1.2": ssl.TLSVersion.TLSv1_2, "1.3": ssl.TLSVersion.TLSv1_3}


class TLSConfigError(UpstreamError):
    """An invalid TLS setting, or TLS files that cannot be used; at connection time
    it refuses the connection before anything is sent."""


def check_private_key(path: str | Path, what: str = "the TLS key") -> Path:
    """A key file must be a regular file of this user's, readable by no one else."""
    path = Path(path)
    try:
        st = path.stat()
    except OSError as exc:
        raise TLSConfigError(f"{what} cannot be read") from exc
    if not stat.S_ISREG(st.st_mode):
        raise TLSConfigError(f"{what} must be a regular file")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise TLSConfigError(f"{what} must belong to the user OmniLink runs as")
    if st.st_mode & 0o077:
        raise TLSConfigError(f"{what} is readable by others; make it 0600")
    return path


def listener_context(cert: str | Path, key: str | Path, alpn: tuple[str, ...] = ()) -> ssl.SSLContext:
    """The server context for every listener: TLS 1.3 only, the operator's pair."""
    check_private_key(key, "the listener's TLS key")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.options |= ssl.OP_NO_COMPRESSION | ssl.OP_NO_RENEGOTIATION
    try:
        context.load_cert_chain(str(cert), str(key))
    except (OSError, ssl.SSLError) as exc:
        raise TLSConfigError("the listener's TLS certificate and key cannot be loaded "
                             "(a PEM certificate chain and its unencrypted PEM key)") from exc
    if alpn:
        context.set_alpn_protocols(list(alpn))
    return context


def check_certificate_name(cert: str | Path, host: str) -> None:
    """The listener certificate must name ``host`` (6a.1): a subjectAltName DNS entry
    equal to it, or a ``*.`` wildcard covering exactly one leftmost label; and it must
    still be valid. Checked at start, so a wrong or expired certificate never serves
    the public name."""
    import time
    try:
        decoded = ssl._ssl._test_decode_cert(str(cert))      # the stdlib's own PEM decoder
    except (OSError, ssl.SSLError, AttributeError, ValueError) as exc:
        raise TLSConfigError("the listener's TLS certificate cannot be read") from exc
    host = host.lower().rstrip(".")
    names = [value.lower().rstrip(".") for kind, value in decoded.get("subjectAltName", ()) if kind == "DNS"]
    head, _, rest = host.partition(".")
    if not any(name == host or (name.startswith("*.") and rest and name[2:] == rest and head) for name in names):
        raise TLSConfigError(f"the listener's TLS certificate does not name --public-host {host} "
                             f"(its DNS names: {', '.join(names) or 'none'})")
    not_after = decoded.get("notAfter")
    if not_after and ssl.cert_time_to_seconds(not_after) <= time.time():
        raise TLSConfigError("the listener's TLS certificate has expired")


def uvicorn_tls(context: ssl.SSLContext | None) -> dict:
    """uvicorn settings that serve exactly this context (none for plaintext)."""
    if context is None:
        return {}
    return {"ssl_context_factory": lambda config, default: context}


def _absolute(value: object, name: str) -> str:
    if not (isinstance(value, str) and value and "\0" not in value and Path(value).is_absolute()):
        raise TLSConfigError(f"tls {name} must be an absolute path")
    return value


@dataclass(frozen=True)
class UpstreamTLS:
    """One upstream's TLS policy; the default is the default trust store, TLS 1.2+."""
    ca_file: str | None = None
    client_cert: str | None = None
    client_key: str | None = None
    min_version: str = "1.2"

    @classmethod
    def parse(cls, value: object) -> "UpstreamTLS":
        if not isinstance(value, dict):
            raise TLSConfigError("tls must be an object")
        unknown = set(value) - {"ca_file", "client_cert", "client_key", "min_version"}
        if unknown:
            raise TLSConfigError("unknown tls fields; allowed: ca_file, client_cert, client_key, min_version")
        ca = _absolute(value["ca_file"], "ca_file") if value.get("ca_file") is not None else None
        cert, key = value.get("client_cert"), value.get("client_key")
        if (cert is None) != (key is None):
            raise TLSConfigError("tls client_cert and client_key go together")
        if cert is not None:
            cert, key = _absolute(cert, "client_cert"), _absolute(key, "client_key")
        version = value.get("min_version", "1.2")
        if version not in VERSIONS:
            raise TLSConfigError('tls min_version must be "1.2" or "1.3"')
        return cls(ca, cert, key, version)

    @classmethod
    def from_flags(cls, flags: dict) -> "UpstreamTLS":
        stored = flags.get("tls")
        return cls() if not stored else cls.parse(stored)

    def to_json(self) -> dict:
        """The stored form: only what differs from the default."""
        out: dict = {}
        if self.ca_file:
            out["ca_file"] = self.ca_file
        if self.client_cert:
            out["client_cert"], out["client_key"] = self.client_cert, self.client_key
        if self.min_version != "1.2":
            out["min_version"] = self.min_version
        return out

    def context(self) -> ssl.SSLContext:
        """A client context, built for each connection from the files as they are now."""
        import httpx
        try:
            if self.ca_file is not None:
                context = ssl.create_default_context(cafile=self.ca_file)
            else:
                context = httpx.create_ssl_context(trust_env=False)  # httpx's default trust store, as before 5c-2
        except (OSError, ssl.SSLError) as exc:
            raise TLSConfigError("the upstream's CA file cannot be loaded") from exc
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        context.minimum_version = VERSIONS[self.min_version]
        context.set_ciphers(TLS12_CIPHERS)
        context.options |= ssl.OP_NO_COMPRESSION | ssl.OP_NO_RENEGOTIATION
        if self.client_cert is not None:
            check_private_key(self.client_key, "the upstream's client key")
            try:
                context.load_cert_chain(self.client_cert, self.client_key)
            except (OSError, ssl.SSLError) as exc:
                raise TLSConfigError("the upstream's client certificate and key cannot be loaded") from exc
        return context

    def grpc_files(self) -> tuple[bytes | None, bytes | None, bytes | None]:
        """(root certificates, client key, client chain) for gRPC, read now. gRPC's
        own TLS accepts 1.2 and 1.3 with ECDHE-AEAD suites only, which is the default
        policy; it cannot be held to 1.3, so ``min_version: "1.3"`` is refused for gRPC
        services when they are configured."""
        try:
            roots = Path(self.ca_file).read_bytes() if self.ca_file else None
            if self.client_cert is None:
                return roots, None, None
            check_private_key(self.client_key, "the upstream's client key")
            return roots, Path(self.client_key).read_bytes(), Path(self.client_cert).read_bytes()
        except OSError as exc:
            raise TLSConfigError("the upstream's TLS files cannot be read") from exc


def parse_upstream_tls(entry: dict, flags: dict, error: type[Exception], *, grpc: bool = False) -> None:
    """Parse an entry's optional ``tls`` into ``flags["tls"]`` (stored only when set)."""
    if "tls" not in entry:
        return
    try:
        policy = UpstreamTLS.parse(entry["tls"])
    except TLSConfigError as exc:
        raise error(str(exc)) from exc
    if grpc and policy.min_version == "1.3":
        raise error('tls min_version "1.3" is not available for gRPC services (gRPC cannot be held to 1.3)')
    stored = policy.to_json()
    if stored:
        flags["tls"] = stored
