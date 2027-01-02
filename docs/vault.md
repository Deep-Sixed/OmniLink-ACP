# OmniLink Vault: setup guide

OmniLink Vault connects OmniLink to a secrets backend you run yourself:
[OpenBao](https://openbao.org) (the default) or HashiCorp Vault. It does two separate jobs,
and you can use either without the other:

- **Upstream credentials.** The gateway reads the credentials of the services behind it
  from the backend instead of from files or environment variables.
- **Secrets for agents.** Agents, scripts and people read and write the secrets you grant
  them through OmniLink, as MCP tools or with `omnilink vault`. You can hold operations for
  your approval, and each one is audited.

Vault is off until you start the gateway with `--vault`. OmniLink does not install, change
or unseal the backend.

This guide sets up one backend on the gateway's own Linux machine. The command blocks were run as
written, except for the example names and paths, on OpenBao 2.7.3 and HashiCorp Vault 2.2.2.

| Step | What you get |
| --- | --- |
| [1](#1-start-the-backend) to [4](#4-create-omnilinks-policies-and-logins) | A backend with an administrator, OmniLink's policies and its logins |
| [5](#5-connect-the-gateway) and [6](#6-keep-an-upstreams-credential-in-the-vault) | The gateway reads upstream credentials from it |
| [7](#7-give-an-agent-its-own-access) and [8](#8-use-secrets) | An agent uses the secrets you grant it |
| [9](#9-approve-operations) to [11](#11-routine-work) | Approvals, the dashboard and routine work |

## Before you start

You need `openssl`, a checkout of this repository, OmniLink installed as in the
[README](../README.md), and the `bao` or `vault` command from the product's own site. Check
the download against its published checksum.

- **Names.** The examples use the backend name `vault.example.com`, the OmniLink client
  `demo`, the upstream `docs` and the project `web`. OmniLink's files are in
  `/home/alice/omnilink`. Replace them with your own.
- **The backend's name need not resolve.** Everything here dials `127.0.0.1` and checks the
  certificate for `vault.example.com`.
- **Use two system users** in a real installation, one for the backend and one for the
  gateway, so that neither can read the other's files.

Run the commands from the repository's root, in one `bash` session with OmniLink's virtual
environment active. Both products use the same commands and the `VAULT_*` variables. Pick
yours first:

```sh
cli=bao                 # or: cli=vault
umask 077               # files made in this session are private to you
export VAULT_ADDR=https://127.0.0.1:8200
export VAULT_TLS_SERVER_NAME=vault.example.com
export VAULT_CACERT=/srv/openbao/tls/ca.crt
```

## 1. Start the backend

Create `/srv/openbao`, owned by the user that runs the backend, then a private certificate
authority and the server's certificate:

```sh
mkdir -p /srv/openbao/{tls,data,audit}
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
  -subj "/CN=OmniLink Vault CA" -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout /srv/openbao/tls/ca.key -out /srv/openbao/tls/ca.crt
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=vault.example.com" \
  -keyout /srv/openbao/tls/server.key -out /srv/openbao/tls/server.csr
cat > /srv/openbao/tls/server.ext <<'EOF'
subjectAltName=DNS:vault.example.com
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
EOF
openssl x509 -req -in /srv/openbao/tls/server.csr -days 365 -extfile /srv/openbao/tls/server.ext \
  -CA /srv/openbao/tls/ca.crt -CAkey /srv/openbao/tls/ca.key -CAcreateserial \
  -out /srv/openbao/tls/server.crt
```

The server certificate lasts one year. Keep `ca.key` offline: it is needed only to issue the
next one.

Save this as `/srv/openbao/server.hcl`:

```hcl
ui           = false
api_addr     = "https://vault.example.com:8200"
cluster_addr = "https://127.0.0.1:8201"

storage "raft" {
  path    = "/srv/openbao/data"
  node_id = "node1"
}

listener "tcp" {
  address         = "127.0.0.1:8200"
  tls_cert_file   = "/srv/openbao/tls/server.crt"
  tls_key_file    = "/srv/openbao/tls/server.key"
  tls_min_version = "tls12"
}
```

Then add the lines for your product to the same file.

OpenBao sets up its audit log here, and refuses to do it through the API:

```hcl
audit "file" "file" {
  options = {
    file_path = "/srv/openbao/audit/audit.log"
  }
}
```

HashiCorp Vault needs this line with `raft` storage, and gets its audit log in step 3:

```hcl
disable_mlock = true
```

With `disable_mlock`, turn off or encrypt the machine's swap, so that secrets in memory are
not written to disk.

Start the server under your service manager, with this command:

```sh server
$cli server -config=/srv/openbao/server.hcl
```

## 2. Initialize and unseal

```sh
$cli operator init -key-shares=5 -key-threshold=3
```

This prints five unseal keys and the initial root token, **once**. Any three keys unseal the
backend, and nobody can recover them for you. Store them in separate places, away from this
machine. Never put them in a repository, a chat or a log.

Unseal it: run this three times, with a different key each time.

```sh unseal
$cli operator unseal
```

The backend is sealed again after every restart. Until you unseal it, vault-backed calls
fail and everything else in OmniLink keeps working.

## 3. Create the administrator

The root token is for this step only. Enter it without showing it:

```sh root
read -rsp 'Root token: ' VAULT_TOKEN && export VAULT_TOKEN
```

On HashiCorp Vault only, turn on the audit log:

```sh vault
$cli audit enable file file_path=/srv/openbao/audit/audit.log
```

Create the three places secrets live:

```sh
$cli secrets enable -path=secret -version=2 kv      # agents' secrets: secret/<project>/<path>
$cli secrets enable -path=human -version=2 kv       # people's own; no agent can reach it
$cli secrets enable -path=omnilink -version=2 kv    # the gateway's upstream credentials
$cli write secret/config cas_required=true max_versions=10
$cli write human/config cas_required=true max_versions=10
```

Create your administrator. The policy must be named `admin`: OmniLink's tools check every
other policy for access that is too broad.

```sh
$cli policy write admin - <<'EOF'
path "*" {
  capabilities = ["create", "read", "update", "delete", "list", "patch", "sudo"]
}
EOF
$cli auth enable -path=userpass-admin userpass
```

```sh password
read -rsp 'New administrator password: ' password && echo
printf %s "$password" | $cli write auth/userpass-admin/users/owner-admin password=- \
  token_policies=admin token_ttl=30m token_max_ttl=2h
unset password
```

Require a code from an authenticator app at every sign-in:

```sh
accessor=$($cli read -field=accessor sys/auth/userpass-admin)
entity=$($cli write -field=id identity/entity name=owner-admin)
$cli write identity/entity-alias name=owner-admin canonical_id="$entity" mount_accessor="$accessor"
method=$($cli write -field=method_id identity/mfa/method/totp issuer="OmniLink Vault" \
  period=30 key_size=20 algorithm=SHA1 digits=6 max_validation_attempts=5)
$cli write identity/mfa/login-enforcement/admin mfa_method_ids="$method" auth_method_accessors="$accessor"
echo "$($cli write -field=url identity/mfa/method/totp/admin-generate \
  method_id="$method" entity_id="$entity")"
```

The `otpauth://` address holds the authenticator's secret, and it is shown once. Add it to
your app, then clear the terminal. Create only this one TOTP method: step 4 uses it for the
dashboard's user too.

Keep the root token in a second variable while you check that the administrator can sign in.
It asks for the password, then the code:

```sh login
root=$VAULT_TOKEN; unset VAULT_TOKEN
$cli login -no-print -method=userpass -path=userpass-admin username=owner-admin
$cli token lookup -format=json | grep '"admin"'
```

**Only if that printed `"admin"`**, revoke the root token:

```sh
VAULT_TOKEN=$root $cli token revoke -self
unset root
```

## 4. Create OmniLink's policies and logins

[`vault_admin.py`](../deploy/openbao/scripts/vault_admin.py) needs only Python, and uses your
administrator's token. The token lasts 30 minutes: if a command says `permission denied`,
sign in again.

```sh
vault_admin() {
  VAULT_TOKEN=$(cat ~/.vault-token) python deploy/openbao/scripts/vault_admin.py \
    --addr https://vault.example.com:8200 --connect 127.0.0.1 --ca "$VAULT_CACERT" "$@"
}
```

```sh configure
vault_admin configure-phase2
```

It asks for a password of at least 16 characters for `owner-dashboard`, the user the
dashboard signs in with, then prints a second `otpauth://` address. Use a different password
from the administrator's, and add the address to your app. You can run the command again
safely.

Create a project, which is a group of secrets you grant together:

```sh
vault_admin add-project web
```

This makes three groups: `g-web-ro` (read and list), `g-web-rw` (also write) and `g-web-rwd`
(also delete).

Now write the gateway's own login to files that only the gateway's user can read:

```sh
mkdir -p /home/alice/omnilink/vault
$cli read -field=role_id auth/approle-omnilink/role/omnilink/role-id \
  > /home/alice/omnilink/vault/role-id
$cli write -f -field=secret_id auth/approle-omnilink/role/omnilink/secret-id \
  > /home/alice/omnilink/vault/secret-id
cp "$VAULT_CACERT" /home/alice/omnilink/vault/ca.crt
```

This login can read `omnilink/` and look up when it expires itself, nothing else. **The `secret-id` expires after 32 days**;
[replace it](#replace-logins-before-they-expire) before then.

## 5. Connect the gateway

Save this as `/home/alice/omnilink/vault.json`. Paths must be absolute. For HashiCorp Vault,
set `backend` to `vault`.

```json
{
  "vault": {
    "backend": "openbao",
    "address": "https://127.0.0.1:8200",
    "server_name": "vault.example.com",
    "ca_file": "/home/alice/omnilink/vault/ca.crt",
    "approle": {
      "role_id_file": "/home/alice/omnilink/vault/role-id",
      "secret_id_file": "/home/alice/omnilink/vault/secret-id"
    },
    "management": {"projects": ["web"]}
  }
}
```

`management` is for the dashboard ([step 10](#10-use-the-dashboard)); list your projects in
it. Leave it out if you do not want the dashboard to sign in to the backend.

Add two options to the gateway's usual command:

```sh gateway
omnilink --config /home/alice/omnilink/gateway.json --port 8700 \
  --vault /home/alice/omnilink/vault.json --secrets-port 8720
```

- `--vault` turns Vault on. The file is read once, when the gateway starts.
- `--secrets-port` serves the secrets API that `omnilink vault` uses. Leave it out if you
  need only upstream credentials or MCP tools. It listens on `127.0.0.1`. For another
  machine on a private network, add `--secrets-bind ADDRESS`, `--tls-cert` and `--tls-key`.
  Public addresses are refused.

## 6. Keep an upstream's credential in the vault

Store the credential at the upstream's own path, `omnilink/upstreams/<namespace>/shared`:

```sh credential
read -rsp 'Credential for docs: ' value && echo
printf %s "$value" | $cli kv put omnilink/upstreams/docs/shared token=-
unset value
```

Then name it in the upstream's entry in `gateway.json`:

```json
{
  "clients": [
    {"id": "demo", "token_sha256": "<replace with 64 hex digits>", "allow": ["mcp:docs/search"]}
  ],
  "servers": [
    {"namespace": "docs", "transport": "http", "url": "http://127.0.0.1:9100/mcp", "allow_private": ["127.0.0.1"],
     "credential": {"vault": "omnilink/upstreams/docs/shared#token"}}
  ]
}
```

It is sent as `Authorization: Bearer <value>`; `header` and `scheme` change that. OmniLink
reads the value for each call, so a new value takes effect on the next one. An upstream can
name only its own path.

In file mode, `omnilink-admin` needs the same `--vault` option for the commands that read
`gateway.json`, such as `pending` and `approve`.

If each client has its own credential for an upstream (principal mode), store it at
`omnilink/upstreams/<namespace>/principals/<client>` and bind it with
`omnilink-admin set-credential CLIENT NAMESPACE --from-vault REF`.

## 7. Give an agent its own access

An agent reaches a secret only if **both** OmniLink and the backend allow it. The client
(`demo` here) must already be in OmniLink, so start the gateway once with it configured.

**In the backend**, create the agent's login and add it to the project:

```sh
vault_admin add-principal agents demo       # use "services" for a service or a script
$cli read -field=role_id auth/approle-agents/role/demo/role-id \
  > /home/alice/omnilink/vault/demo-role-id
$cli write -f -field=secret_id auth/approle-agents/role/demo/secret-id \
  > /home/alice/omnilink/vault/demo-secret-id
member=$($cli read -field=id identity/entity/name/principal-demo)
$cli write identity/group/name/g-web-rw member_entity_ids="$member"
```

The last command **replaces** the group's members. To keep others, list every ID, separated
by commas, or use the dashboard's Access page (registry mode).

**In OmniLink**, stop the gateway, then record the login and grant a path:

```sh offline
admin="omnilink-admin --config /home/alice/omnilink/gateway.json"
$admin vault-identity demo agents \
  --role-id-file /home/alice/omnilink/vault/demo-role-id \
  --secret-id-file /home/alice/omnilink/vault/demo-secret-id
rm /home/alice/omnilink/vault/demo-role-id /home/alice/omnilink/vault/demo-secret-id   # OmniLink keeps its own copy
$admin vault-grant demo secret/web/ --ops read,list,write --approval writes
$admin vault-name WEB_API secret/web/api#token
$admin vault-access
```

Start the gateway again. What you just set:

- **`--ops`**: any of `read`, `list`, `write` and `delete`. When several grants match a path,
  the most specific one decides alone.
- **`--approval`**: `none` (the default), `writes` (writes and deletes wait for you) or
  `reads` (everything does).
- **`--public-route`**: lets clients that sign in with OAuth, such as cloud agents, use the
  grant too. It is off by default. A secret an agent reads enters its conversation, so
  turn this on only for secrets you accept sharing that way.
- **`vault-name`**: a short name for one field, which works as an environment variable name.
- **`vault-limits`**: hourly limits. The defaults are 120 reads and 30 writes per client.

## 8. Use secrets

Create a secret as the administrator. `-cas=0` means it must not exist yet:

```sh secret
read -rsp 'Value: ' value && echo
printf %s "$value" | $cli kv put -cas=0 secret/web/api token=-
unset value
```

**On the command line**, the agent signs in once with its OmniLink token, the one whose hash
is in `gateway.json`. The token is kept in the desktop keyring, or in a private file:

```sh agent
omnilink vault login --url http://127.0.0.1:8720
```

```sh
omnilink vault status WEB_API
omnilink vault list secret/web/
omnilink vault run --name WEB_API -- sh -c 'test -n "$WEB_API" && echo the command has it'
```

Prefer `run`: the value goes only to that command's environment. `omnilink vault get WEB_API`
prints the value. `set` reads the new one from standard input, never from an argument:

```sh set
printf %s 'a new value' | omnilink vault set WEB_API
```

With `--approval writes`, that command stops with `approval required` until you approve it.

**Over MCP**, the client sees `omnilink_vault_status`, `_get`, `_list`, `_meta`, `_set` and
`_delete` once it has a usable grant. A client whose only grants use `--approval reads` is
not shown them.

## 9. Approve operations

A held operation waits up to 24 hours. Approve it on the dashboard's Approvals page (registry
mode), or stop the gateway and use the command line:

```sh approvals
$admin vault-approvals
```

This lists who asked for what, never the value, with an ID and a review token. Approve
exactly what is listed, or refuse it:

```sh approve
$admin vault-approve ID --review TOKEN
```

```sh deny
$admin vault-deny ID
```

The agent then repeats the same operation, and it runs once. An approval covers only that
client, operation, path, value, version and route (OAuth or private).

## 10. Use the dashboard

The dashboard is at `http://127.0.0.1:8701/dashboard/`, on the gateway's port plus one. It
needs an OmniLink administrator, created while the gateway is stopped with
`omnilink-admin --config gateway.json create-admin NAME --role admin`.

On its Vault page, sign in to the backend as `owner-dashboard`, with that user's password and
code. A session lasts at most one hour. You can then manage the listed projects' secrets, and
see bindings, access, health and approvals.

In file mode these pages are mostly read-only, and you make changes with `omnilink-admin` as
in this guide. `omnilink-admin migrate-to-registry` moves the configuration into the database
for good and lets the dashboard change it.

After `add-project`, add the project to `management.projects` and restart the gateway.

## 11. Routine work

### Replace logins before they expire

The gateway's login and each agent's last 32 days (768 hours, both backends' default
`max_lease_ttl`). This is separate from the tokens issued at each sign-in, which last minutes
and renew by themselves.

OmniLink checks every hour when each login expires. The dashboard's Health page shows it, and
with 14, 7, 3 and 1 day left a warning goes to the gateway's log, the audit log and the
dashboard's status strip. Nothing is sent by email, so look at one of them.

The days left are counted by the backend's clock, not by the clock of the machine OmniLink runs
on: each check reads the backend's time from the answers that also give the expiry, and makes
no other call for it. Setting OmniLink's clock forward or back therefore changes no warning.
Between checks, and while the backend is sealed or does not answer, OmniLink runs that last
reading on with a clock that cannot be set, for 24 hours at most. The Health page then still
shows the days left, and says what the last check met.

If the backend's time cannot be read, or the last reading is more than 24 hours old, the page
shows the expiry date and Unknown for the time left. OmniLink then makes no warning, shows
nothing in the strip for that login, writes one line to the gateway's log that says why in one
word, and checks again every 5 minutes. A warning already made is still recorded in the audit
log. A restarted gateway knows no time until the backend has answered once. The words in the
log are `missing` (no `Date` on an answer), `malformed`, `repeated` (more than one),
`intermediary` (the answer came through a proxy or from a cache), `inconsistent` (the sign-in
and the lookup disagree) and `incompatible` (the time is before the login was made, or more
than 5 minutes after it expired).

What this cannot do:

- A backend whose own clock is wrong is believed, because that clock is the one that ends the
  login. If it runs ahead, warnings come early and the logins really do stop early. If it is
  set back, a warning already made is neither repeated nor withdrawn. Keep the backend host's
  clock synchronised.
- The backend gives its time in whole seconds, so the time left is right to within a few
  seconds.
- Only a direct connection to the backend is supported, as this guide sets it up. Through a
  proxy, a load balancer or a cache that says so in its answers (`Via` or `Age`), the time is not
  trusted and the time left reads Unknown. One that does not say so cannot be told from the
  backend: if it puts its own time on the answers, that time is believed, and a wrong clock there
  makes warnings early or late.
- A login that expires while the backend has been out of reach for more than 24 hours gets no
  "expired" warning afterwards. The page shows that it is refused.
- A warning can be given a second time: if the audit log refuses its record, the login is
  replaced meanwhile, and the old one is then put back; or after a restart, if neither the audit
  log nor the file beside the database can be written, or if OmniLink was killed between writing
  the log line and that file. None is lost by that.
- HashiCorp Vault may still accept a login for up to a minute after its expiry. OmniLink says
  it has expired from the time of the expiry.

Every dashboard role sees in the strip how many days are left, without a name; the Health
page's list is for administrators. The Audit page, which every role can read, does name the
client and the expiry in its warning events, as it names the client in other events.

If the page says Unknown and that OmniLink may not look a login up, it was set up before this
check existed. Run `vault_admin configure-phase2` again for the gateway's login, and
`vault_admin add-principal` again for each agent's. Existing logins stay valid.

To see when the gateway's login expires without the dashboard:

```sh
$cli write auth/approle-omnilink/role/omnilink/secret-id/lookup \
  secret_id=- < /home/alice/omnilink/vault/secret-id | grep expiration_time
```

To replace it, write a new file and move it into place. The gateway reads it at its next
login, within about 15 minutes, without a restart:

```sh
$cli write -f -field=secret_id auth/approle-omnilink/role/omnilink/secret-id \
  > /home/alice/omnilink/vault/secret-id.new
mv /home/alice/omnilink/vault/secret-id.new /home/alice/omnilink/vault/secret-id
```

For an agent, make new login files as in step 7 and run `vault-identity` again with the
gateway stopped. An old `secret-id` works until it expires. If one may have leaked, revoke it
at once with the `secret-id/destroy` endpoint, or remove the role.

### Stop access quickly

With the gateway stopped, `$admin vault-suspend demo` stops one client and
`$admin vault-suspend --all` stops everyone; `vault-resume` undoes either. In registry mode
the dashboard's Access page does the same without a stop. This covers agents' secrets only,
not upstream credentials.

### Back up

```sh
$cli operator raft snapshot save /srv/openbao/vault.snap
```

A snapshot is encrypted, and restoring it needs the unseal keys that were current when it was
taken. Copy it to another machine, and test a restore. `omnilink-admin backup` does not
include agents' vault logins: after restoring OmniLink, run `vault-identity` again.

### Finish a session

```sh
$cli token revoke -self
rm -f ~/.vault-token
```

## If something fails

| What you see | Likely cause |
| --- | --- |
| `sealed` | The backend restarted: unseal it |
| `sealed or unreachable`, exit code 78 from `omnilink vault` | As `sealed` or `unavailable`, or OmniLink itself is not reachable |
| `unavailable` | The backend is down, the certificate does not match `server_name`, or a `secret-id` expired. After a failed login OmniLink waits 30 seconds, and up to 5 minutes, before it tries again. The gateway's log names the cause |
| `vault credentials need the --vault file` | `omnilink` or `omnilink-admin` was run without `--vault` |
| The Health page says Unknown for a login's time left, with its expiry date | The backend's time could not be read, or was last read more than 24 hours ago: see [Replace logins before they expire](#replace-logins-before-they-expire). The gateway's log says why |
| `suspended` | The client is suspended or has no `vault-identity`, or everyone is suspended |
| `not allowed` | No OmniLink grant covers the path, or the client is not in the project's backend group |
| `approval required` | It waits for you: [step 9](#9-approve-operations) |
| A vault command of `omnilink-admin` is refused because the database is in use | The gateway is running: stop it first |

[`monitor.py`](../deploy/openbao/monitor/monitor.py) can check the backend on a schedule; its
settings are at the top of the file. It expects the `/srv/openbao` layout used here.
With `--full` it also reports every policy that reaches AppRole logins beyond a login's own
lookup, that can change policies, or that it cannot read in full. It looks at the rights a
policy gives directly. It does not see which policies a role or an identity has, or who can
change that, and it does not check the policy named `admin`.
