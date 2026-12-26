# OAuth clients and redirect URIs

OmniLink's OAuth listener (`--oauth-port`) serves public clients only: no client
secret, PKCE S256 required. A client gets there in one of two ways, and each decides
where OmniLink may send its authorization code.

## Dynamic client registration (`POST /register`)

A client registers its redirect URIs (RFC 7591). Each must be one of:

- `https` on a host the operator allows as a whole: `--oauth-redirect-host HOST`
  (repeatable). Any path on that host is accepted.
- Exactly an `https` URI the operator allows: `--oauth-redirect-uri URI` (repeatable).
  It allows only itself, not another path, query, port or subdomain on its host.
- `http` on a loopback address (RFC 8252), always allowed.

No redirect URI may carry credentials or a fragment.

An exact URI is compared in the normal form a client's registration gets: the scheme
and host are lower-cased and a default port is dropped, so `HTTPS://Client.Example:443/cb`
is `https://client.example/cb`. Its path and query must match as written.

A client registers all its redirect URIs at once, and one refused refuses the whole
registration. The refusal names the refused scheme and host, never the path or query,
in `error_description` and in a warning on the `omnilink.oauth` logger, so the operator
can see what to allow. At most 100 clients are kept; clients never granted access make
room after a day.

Prefer `--oauth-redirect-uri` for a host you do not trust as a whole, such as a
provider's staging or testing host that its client registers along with its
production callbacks.

## Client ID Metadata Documents

A client may skip registration: its `client_id` is the `https` URL of a JSON document
describing it (draft-ietf-oauth-client-id-metadata-document; the MCP authorization
specification's preferred registration). This is off unless the operator lists the
hosts whose documents OmniLink fetches: `--oauth-client-metadata-host HOST`
(repeatable). Then the server metadata advertises
`client_id_metadata_document_supported`.

**What OmniLink fetches.** Only an `https` URL on a listed host, with a path, and no
query, fragment, credentials, port or dot segments (512 characters at most). It sends a
plain `GET`, follows no redirect, waits at most 5 seconds in all and reads at most
5 KiB. It makes at most 20 such requests a minute for clients it does not keep yet, and
another 20 for clients it does; past that, the client is unknown until the next minute.
Nothing is fetched from a host that is not listed.

**What a document must be.**
- A JSON object whose `client_id` is exactly the URL it came from.
- A public client: no `client_secret`, and `token_endpoint_auth_method` absent or
  `none`.
- One to 20 `redirect_uris`, each `https` on a DNS host name or `http` on loopback, with
  no credentials or fragment.
- `grant_types` within `authorization_code` and `refresh_token`, and `response_types`
  `code`.

Only `client_name`, `client_uri` and `logo_uri` are kept besides; anything else in the
document is ignored.

**Its redirect URIs are the document's.** They are trusted for that client only, so
they need no `--oauth-redirect-host` or `--oauth-redirect-uri` entry, and clients from
`/register` gain nothing from them. The authorization request's redirect must be exactly
one of them.

**Its scopes** are the data planes' (`mcp`, `a2a`, `rest`), never the management API's,
whatever the document asks for.

**Kept and cached.** A valid document is kept as an OAuth client, so its grants and
tokens refer to it as to any other client, and it is used for 5 minutes before it is
fetched again. It is audited as `oauth.client_registered` with reason
`metadata_document` when it is new or has changed. A document that cannot be fetched or
is invalid makes the client unknown, with no stale copy used. It is audited as
`oauth.client_metadata_refused` with its URL and the reason, and logged with its host.

**Consent.** The consent page names the client by its document's `client_name`, which is
the client's own claim, and shows its `client_id`, the document URL, which is what
OmniLink verified.

## Seeing what is allowed

The management API's `GET /endpoints` and the dashboard's Endpoints page list the
redirect hosts, exact redirect URIs and metadata hosts, each with the principal
`--oauth-principal-hint HOST=PRINCIPAL` preselects for it on the consent page.
