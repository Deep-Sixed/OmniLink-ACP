#!/usr/bin/env python3
"""Capability probe for OmniLink Vault (phase 1 of docs/openbao-secrets-design.md).

Checks, against a DISPOSABLE development server of OpenBao or HashiCorp Vault, every
backend behaviour the design depends on and left to phase 1 to confirm. It writes
only throwaway values and must never be pointed at a server that holds real secrets.

Usage:
    capability_probe.py --addr http://127.0.0.1:8200 --root-token root [--json out.json]

Standard library only. Exit 0 when every check passed, 1 otherwise, 2 if the server
is sealed. The last check SEALS the server: use a fresh development server per run.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import secrets
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


class Backend:
    def __init__(self, addr: str):
        self.addr = addr.rstrip('/')

    def call(self, method: str, path: str, token: str | None = None, body: dict | None = None,
             bearer: bool = False) -> tuple[int, dict]:
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(f'{self.addr}/v1/{path.lstrip("/")}', data=data, method=method)
        req.add_header('Content-Type', 'application/json')
        if token:
            if bearer:
                req.add_header('Authorization', f'Bearer {token}')
            else:
                req.add_header('X-Vault-Token', token)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                raw = resp.read()
                return resp.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                return exc.code, (json.loads(raw) if raw else {})
            except ValueError:
                return exc.code, {'raw': raw.decode(errors='replace')[:200]}


def totp(secret_b32: str, at: float | None = None, step: int = 30, digits: int = 6) -> str:
    key = base64.b32decode(secret_b32.upper() + '=' * (-len(secret_b32) % 8))
    counter = int((time.time() if at is None else at) // step)
    digest = hmac.new(key, struct.pack('>Q', counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def project_policy(project: str, level: str) -> str:
    """p-<project>-ro|rw|rwd, as the administrator writes them (design, Agent and CLI access)."""
    data = {'ro': ['read'], 'rw': ['read', 'create', 'update'],
            'rwd': ['read', 'create', 'update', 'delete']}[level]
    text = (f'path "secret/data/{project}/*" {{ capabilities = {json.dumps(data)} }}\n'
            f'path "secret/metadata/{project}/*" {{ capabilities = ["read", "list"] }}\n')
    if level == 'rwd':
        text += f'path "secret/delete/{project}/*" {{ capabilities = ["update"] }}\n'
    return text


def manager_policy(projects: list[str]) -> str:
    """The dashboard's management policy: a superset of every p-* policy of the listed
    projects, plus g-* group membership; no policy, role or auth writes."""
    text = ''
    for project in projects:
        text += (f'path "secret/data/{project}/*" {{ capabilities = ["read", "create", "update", "delete"] }}\n'
                 f'path "secret/delete/{project}/*" {{ capabilities = ["update"] }}\n'
                 f'path "secret/metadata/{project}/*" {{ capabilities = ["read", "list"] }}\n')
    text += ('path "identity/group/name/g-*" {\n'
             '  capabilities = ["read", "update"]\n'
             '  allowed_parameters = { "member_entity_ids" = [] }\n'
             '}\n'
             'path "auth/token/lookup-self" { capabilities = ["read"] }\n'
             'path "auth/token/renew-self" { capabilities = ["update"] }\n'
             'path "auth/token/revoke-self" { capabilities = ["update"] }\n'
             'path "sys/capabilities-self" { capabilities = ["update"] }\n')
    return text


class Probe:
    def __init__(self, b: Backend, root: str):
        self.b, self.root, self.results = b, root, []

    def record(self, item: str, ok: bool | None, detail: str) -> None:
        """ok None marks an informational record that does not decide the exit code."""
        self.results.append({'item': item, 'ok': None if ok is None else bool(ok), 'detail': detail})

    def must(self, status: int, body: dict, expected=(200, 204), what: str = '') -> dict:
        if status not in expected:
            raise RuntimeError(f'{what}: HTTP {status} {json.dumps(body)[:300]}')
        return body

    # -- setup --------------------------------------------------------------------------------

    def setup(self) -> None:
        b, r = self.b, self.root
        for mount in ('omnilink', 'secret', 'human'):
            b.call('DELETE', f'sys/mounts/{mount}', r)
            self.must(*b.call('POST', f'sys/mounts/{mount}', r, {'type': 'kv', 'options': {'version': '2'}}),
                      what=f'mount {mount}')
            self.must(*b.call('POST', f'{mount}/config', r, {'cas_required': True, 'max_versions': 10}),
                      what=f'config {mount}')
        for mount in ('userpass-dashboard', 'userpass-admin'):
            b.call('POST', f'sys/auth/{mount}', r, {'type': 'userpass'})
        for mount in ('approle-agents', 'approle-omnilink'):
            b.call('POST', f'sys/auth/{mount}', r, {'type': 'approle'})
        policies = {
            'p-alpha-ro': 'path "secret/data/alpha/*" { capabilities = ["read"] }\n'
                          'path "secret/metadata/alpha/*" { capabilities = ["read", "list"] }\n',
            'p-alpha-rw': 'path "secret/data/alpha/*" { capabilities = ["read", "create", "update"] }\n'
                          'path "secret/metadata/alpha/*" { capabilities = ["read", "list"] }\n',
            'p-beta-rw': 'path "secret/data/beta/*" { capabilities = ["read", "create", "update"] }\n'
                         'path "secret/metadata/beta/*" { capabilities = ["read", "list"] }\n',
            'admin-like': 'path "*" { capabilities = ["create", "read", "update", "delete", "list", "sudo"] }\n',
            'omnilink-manager': (
                'path "auth/token/lookup-self" { capabilities = ["read"] }\n'
                'path "auth/token/renew-self" { capabilities = ["update"] }\n'
                'path "auth/token/revoke-self" { capabilities = ["update"] }\n'),
        }
        for name, text in policies.items():
            self.must(*b.call('PUT', f'sys/policies/acl/{name}', r, {'policy': text}), what=f'policy {name}')
        self.must(*b.call('POST', 'auth/approle-agents/role/claude-code', r,
                          {'token_policies': ['p-alpha-ro'], 'token_ttl': '15m'}), what='role')

    # -- checks -------------------------------------------------------------------------------

    def check_token_transport(self) -> None:
        s1, _ = self.b.call('GET', 'auth/token/lookup-self', self.root)
        s2, _ = self.b.call('GET', 'auth/token/lookup-self', self.root, bearer=True)
        self.record('Token transport: X-Vault-Token and Authorization: Bearer', s1 == 200 and s2 == 200,
                    f'X-Vault-Token {s1}, Bearer {s2}')

    def check_health(self) -> None:
        s, body = self.b.call('GET', 'sys/health')
        self.record('Health: unsealed active returns 200', s == 200 and body.get('sealed') is False,
                    f'HTTP {s}, initialized={body.get("initialized")}, sealed={body.get("sealed")}, '
                    f'version={body.get("version")}, cluster_id present={bool(body.get("cluster_id"))}')

    def check_kv(self) -> None:
        b, r = self.b, self.root
        s, body = b.call('POST', 'secret/data/alpha/token', r, {'data': {'value': 'x1'}})
        self.record('KV v2: write without cas refused when cas_required', s == 400,
                    f'HTTP {s} {"; ".join(body.get("errors", []))[:160]}')
        s, _ = b.call('POST', 'secret/data/alpha/token', r, {'data': {'value': 'x1'}, 'options': {'cas': 0}})
        s2, body2 = b.call('POST', 'secret/data/alpha/token', r, {'data': {'value': 'x2'}, 'options': {'cas': 0}})
        self.record('KV v2: create with cas=0, stale cas refused', s == 200 and s2 == 400,
                    f'create {s}, stale cas HTTP {s2} {"; ".join(body2.get("errors", []))[:160]}')
        s, body = b.call('LIST', 'secret/metadata/alpha', r)
        s_m, meta = b.call('GET', 'secret/metadata/alpha/token', r)
        self.record('KV v2: metadata list and read', s == 200 and 'token' in body.get('data', {}).get('keys', [])
                    and s_m == 200, f'list {s}, metadata {s_m}, current_version='
                    f'{meta.get("data", {}).get("current_version")}')
        s, _ = b.call('DELETE', 'secret/data/alpha/token', r)
        s_r, body_r = b.call('GET', 'secret/data/alpha/token', r)
        deleted = body_r.get('data', {}).get('metadata', {}).get('deletion_time', '') if s_r in (200, 404) else ''
        self.record('KV v2: soft delete keeps the version recoverable', s == 204 and bool(deleted),
                    f'delete {s}, read after delete HTTP {s_r}, deletion_time set={bool(deleted)}')

    def check_errors(self) -> None:
        b, r = self.b, self.root
        tok = self.must(*b.call('POST', 'auth/token/create', r, {'policies': ['p-alpha-ro'], 'ttl': '5m'}),
                        what='token')['auth']['client_token']
        s, body = b.call('GET', 'secret/data/beta/x', tok)
        self.record('Errors: permission denied', s == 403, f'HTTP {s} {body.get("errors")}')

    def check_group_membership(self) -> None:
        """The design's mechanism: the dashboard may change only the members of the
        predefined g-* groups; each group's policies are set by the administrator."""
        b, r = self.b, self.root
        for name in ('g-alpha-rw', 'admins', 'g-evil'):        # a re-run starts clean
            b.call('DELETE', f'identity/group/name/{name}', r)
        self.must(*b.call('POST', 'identity/group', r, {'name': 'g-alpha-rw', 'policies': ['p-alpha-rw']}),
                  what='group g-alpha-rw')
        self.must(*b.call('POST', 'identity/group', r, {'name': 'admins', 'policies': ['admin-like']}),
                  what='group admins')
        self.must(*b.call('PUT', 'sys/policies/acl/group-manager', r, {'policy': (
            'path "identity/group/name/g-*" {\n'
            '  capabilities = ["read", "update"]\n'
            '  allowed_parameters = { "member_entity_ids" = [] }\n'
            '}\n')}), what='group-manager policy')
        mgr = self.must(*b.call('POST', 'auth/token/create', r, {'policies': ['group-manager'], 'ttl': '5m'}),
                        what='manager token')['auth']['client_token']
        role_id = b.call('GET', 'auth/approle-agents/role/claude-code/role-id', r)[1]['data']['role_id']

        def login() -> dict:
            sid = b.call('POST', 'auth/approle-agents/role/claude-code/secret-id', r)[1]['data']['secret_id']
            return b.call('POST', 'auth/approle-agents/login', None, {'role_id': role_id, 'secret_id': sid})[1][
                'auth']

        entity = login()['entity_id']
        cases = [
            ('add a member to g-alpha-rw', 'g-alpha-rw', {'member_entity_ids': [entity]}, True),
            ('change g-alpha-rw policies (list)', 'g-alpha-rw', {'policies': ['admin-like']}, False),
            ('change g-alpha-rw policies (comma string)', 'g-alpha-rw', {'policies': 'p-alpha-rw,admin-like'}, False),
            ('members plus policies', 'g-alpha-rw', {'member_entity_ids': [entity], 'policies': ['admin-like']},
             False),
            ('nest another group', 'g-alpha-rw', {'member_group_ids': ['x']}, False),
            ('add a member to a non-g-* group', 'admins', {'member_entity_ids': [entity]}, False),
            ('create a g-* group with policies', 'g-evil', {'policies': ['admin-like']}, False),
        ]
        outcomes, ok = [], True
        for label, group, body, allowed in cases:
            s, _ = b.call('POST', f'identity/group/name/{group}', mgr, body)
            got = s in (200, 204)
            ok &= got == allowed
            outcomes.append(f'{label}: HTTP {s} ({"allowed" if got else "refused"})')
        policies = b.call('GET', 'identity/group/name/g-alpha-rw', r)[1]['data']['policies']
        tok = login()['client_token']
        look = b.call('GET', 'auth/token/lookup-self', tok)[1]['data']
        s_w, _ = b.call('POST', 'secret/data/alpha/via-group', tok, {'data': {'value': 'x'}, 'options': {'cas': 0}})
        s_a, _ = b.call('LIST', 'sys/policies/acl', tok)
        ok &= policies == ['p-alpha-rw'] and look.get('identity_policies') == ['p-alpha-rw'] and s_w == 200 \
            and s_a == 403
        self.record('Dashboard changes only g-* group members; group policies stay the administrator\'s', ok,
                    '; '.join(outcomes) + f'; g-alpha-rw policies {policies}; member token identity_policies '
                    f'{look.get("identity_policies")}, writes its project HTTP {s_w}, lists policies HTTP {s_a}')

    def check_membership_removal(self) -> None:
        """Removing a principal from a g-* group takes effect on tokens it already holds."""
        b, r = self.b, self.root
        b.call('DELETE', 'identity/group/name/g-gamma-rw', r)
        b.call('PUT', 'sys/policies/acl/p-gamma-rw', r, {'policy': project_policy('gamma', 'rw')})
        role_id = b.call('GET', 'auth/approle-agents/role/claude-code/role-id', r)[1]['data']['role_id']
        sid = b.call('POST', 'auth/approle-agents/role/claude-code/secret-id', r)[1]['data']['secret_id']
        auth = b.call('POST', 'auth/approle-agents/login', None, {'role_id': role_id, 'secret_id': sid})[1]['auth']
        tok, entity = auth['client_token'], auth['entity_id']
        self.must(*b.call('POST', 'identity/group', r, {'name': 'g-gamma-rw', 'policies': ['p-gamma-rw'],
                                                         'member_entity_ids': [entity]}), what='g-gamma-rw')
        s_in, _ = b.call('POST', 'secret/data/gamma/x', tok, {'data': {'v': '1'}, 'options': {'cas': 0}})
        self.must(*b.call('POST', 'identity/group/name/g-gamma-rw', r, {'member_entity_ids': []}), what='remove')
        s_out, _ = b.call('GET', 'secret/data/gamma/x', tok)
        s_w, _ = b.call('POST', 'secret/data/gamma/x', tok, {'data': {'v': '2'}, 'options': {'cas': 1}})
        self.record('Removing a group member takes effect on its already-issued token',
                    s_in == 200 and s_out == 403 and s_w == 403,
                    f'member writes HTTP {s_in}; after removal, same token reads HTTP {s_out}, writes HTTP {s_w}')

    def check_manager_self_membership(self) -> None:
        """A management session that adds its own entity to a g-* group gains nothing:
        its policy is a superset of every p-* policy it can reach through groups."""
        b, r = self.b, self.root
        projects = ['alpha', 'beta']
        for project in projects:
            for level in ('ro', 'rw', 'rwd'):
                b.call('PUT', f'sys/policies/acl/p-{project}-{level}', r, {'policy': project_policy(project, level)})
                b.call('DELETE', f'identity/group/name/g-{project}-{level}', r)
                self.must(*b.call('POST', 'identity/group', r, {'name': f'g-{project}-{level}',
                                                                 'policies': [f'p-{project}-{level}']}),
                          what=f'g-{project}-{level}')
        b.call('PUT', 'sys/policies/acl/omnilink-manager-full', r, {'policy': manager_policy(projects)})
        b.call('POST', 'sys/auth/userpass-mgr', r, {'type': 'userpass'})
        pw = 'probe-only-' + secrets.token_hex(8)
        self.must(*b.call('POST', 'auth/userpass-mgr/users/owner-dashboard', r,
                          {'password': pw, 'token_policies': ['omnilink-manager-full']}), what='mgr user')
        auth = b.call('POST', 'auth/userpass-mgr/login/owner-dashboard', None, {'password': pw})[1]['auth']
        tok, entity = auth['client_token'], auth['entity_id']
        paths = [f'secret/{kind}/{p}/x' for p in projects + ['gamma'] for kind in ('data', 'delete', 'metadata', 'destroy')]
        paths += ['omnilink/data/x', 'human/data/x', 'sys/policies/acl/x', 'auth/approle-agents/role/x']

        def caps() -> dict:
            body = b.call('POST', 'sys/capabilities-self', tok, {'paths': paths})[1]
            return {p: sorted(body.get(p) or body.get('data', {}).get(p) or []) for p in paths}

        before = caps()
        added = []
        for project in projects:
            for level in ('ro', 'rw', 'rwd'):
                s, _ = b.call('POST', f'identity/group/name/g-{project}-{level}', tok, {'member_entity_ids': [entity]})
                added.append(s)
        after = caps()
        gained = {p: (before[p], after[p]) for p in paths if set(after[p]) - set(before[p])}
        self.record('A management session adding itself to g-* groups gains no capability',
                    all(s in (200, 204) for s in added) and not gained,
                    f'self-add HTTP {sorted(set(added))}; capabilities gained: {gained or "none"} '
                    f'(checked {len(paths)} paths, including other projects, destroy, omnilink/, human/, sys, auth)')

    def check_token_policies_glob(self) -> None:
        """Recorded, not relied on: an allowed_parameters glob on token_policies is
        bypassed by a comma-separated string on both backends (found in phase 1)."""
        b, r = self.b, self.root
        self.must(*b.call('PUT', 'sys/policies/acl/glob-manager', r, {'policy': (
            'path "auth/approle-agents/role/*" {\n'
            '  capabilities = ["update"]\n'
            '  allowed_parameters = { "token_policies" = ["p-*"] }\n'
            '}\n')}), what='glob-manager policy')
        mgr = self.must(*b.call('POST', 'auth/token/create', r, {'policies': ['glob-manager'], 'ttl': '5m'}),
                        what='glob token')['auth']['client_token']
        s_list, _ = b.call('POST', 'auth/approle-agents/role/claude-code', mgr, {'token_policies': ['p-alpha-rw']})
        s_str, _ = b.call('POST', 'auth/approle-agents/role/claude-code', mgr,
                          {'token_policies': 'p-alpha-rw,admin-like'})
        now = b.call('GET', 'auth/approle-agents/role/claude-code', r)[1]['data']['token_policies']
        b.call('POST', 'auth/approle-agents/role/claude-code', r, {'token_policies': ['default']})
        self.record('INFO: token_policies "p-*" glob (not used by the design)', None,
                    f'list ["p-alpha-rw"] HTTP {s_list}; comma string "p-alpha-rw,admin-like" HTTP {s_str}, '
                    f'role then held {now}' + ('  <- BYPASS: the glob does not confine token_policies'
                                              if 'admin-like' in (now or []) else ''))

    def check_lookup_identity_policies(self) -> None:
        b, r = self.b, self.root
        self.must(*b.call('POST', 'auth/userpass-dashboard/users/owner-dashboard', r,
                          {'password': 'probe-only-' + secrets.token_hex(4), 'token_policies': ['omnilink-manager']}),
                  what='user')
        pw = 'probe-only-' + secrets.token_hex(8)
        self.must(*b.call('POST', 'auth/userpass-dashboard/users/owner-dashboard', r, {'password': pw}), what='pw')
        s, body = b.call('POST', 'auth/userpass-dashboard/login/owner-dashboard', None, {'password': pw})
        auth = body.get('auth') or {}
        entity = auth.get('entity_id')
        if not entity:
            self.record('lookup-self reports identity-derived policies', False, f'login HTTP {s}, no entity')
            return
        b.call('DELETE', 'identity/group/name/probe-group', r)
        self.must(*b.call('POST', 'identity/group', r, {'name': 'probe-group', 'policies': ['admin-like'],
                                                         'member_entity_ids': [entity]}), what='group')
        s, body = b.call('POST', 'auth/userpass-dashboard/login/owner-dashboard', None, {'password': pw})
        tok = body['auth']['client_token']
        s, look = b.call('GET', 'auth/token/lookup-self', tok)
        data = look.get('data', {})
        self.record('lookup-self reports identity-derived policies', 'admin-like' in (data.get('identity_policies') or []),
                    f'policies={data.get("policies")}, identity_policies={data.get("identity_policies")}, '
                    f'login auth.identity_policies={body["auth"].get("identity_policies")}')
        b.call('DELETE', 'identity/group/name/probe-group', r)
        self.pw = pw

    def check_totp_mfa(self) -> None:
        b, r = self.b, self.root
        b.call('DELETE', 'identity/mfa/login-enforcement/dashboard', r)
        s, body = b.call('POST', 'identity/mfa/method/totp', r,
                         {'issuer': 'omnilink-probe', 'period': 30, 'key_size': 20, 'algorithm': 'SHA1',
                          'digits': 6})
        method = (body.get('data') or {}).get('method_id')
        if not method:
            self.record('Userpass login with TOTP MFA', False, f'create TOTP method: HTTP {s} {body.get("errors")}')
            return
        accessor = b.call('GET', 'sys/auth', r)[1]
        accessor = (accessor.get('data') or accessor).get('userpass-dashboard/', {}).get('accessor')
        s, body = b.call('POST', 'identity/mfa/login-enforcement/dashboard', r,
                         {'mfa_method_ids': [method], 'auth_method_accessors': [accessor]})
        if s not in (200, 204):
            self.record('Userpass login with TOTP MFA', False, f'login enforcement: HTTP {s} {body.get("errors")}')
            return
        s, login = b.call('POST', 'auth/userpass-dashboard/login/owner-dashboard', None, {'password': self.pw})
        auth = login.get('auth') or {}
        req = auth.get('mfa_requirement') or {}
        entity = auth.get('entity_id') or ''
        if not req:
            self.record('Userpass login with TOTP MFA', False, f'login without MFA requirement: HTTP {s}, '
                        f'client_token issued={bool(auth.get("client_token"))}')
            return
        if not entity:
            lookup = b.call('POST', 'identity/lookup/entity', r,
                            {'alias_name': 'owner-dashboard', 'alias_mount_accessor': accessor})[1]
            entity = (lookup.get('data') or {}).get('id', '')
        s, gen = b.call('POST', 'identity/mfa/method/totp/admin-generate', r,
                        {'method_id': method, 'entity_id': entity})
        url = (gen.get('data') or {}).get('url', '')
        secret_b32 = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).get('secret', [''])[0]
        if not secret_b32:
            self.record('Userpass login with TOTP MFA', False, f'admin-generate: HTTP {s} {gen.get("errors")}')
            return
        # A fresh login, after the TOTP secret exists, then validate with the current code.
        s, login = b.call('POST', 'auth/userpass-dashboard/login/owner-dashboard', None, {'password': self.pw})
        req = (login.get('auth') or {}).get('mfa_requirement') or {}
        s_bad, _ = b.call('POST', 'sys/mfa/validate', None,
                          {'mfa_request_id': req.get('mfa_request_id'), 'mfa_payload': {method: ['000000']}})
        s, login = b.call('POST', 'auth/userpass-dashboard/login/owner-dashboard', None, {'password': self.pw})
        req = (login.get('auth') or {}).get('mfa_requirement') or {}
        s_ok, done = b.call('POST', 'sys/mfa/validate', None,
                            {'mfa_request_id': req.get('mfa_request_id'), 'mfa_payload': {method: [totp(secret_b32)]}})
        tok = (done.get('auth') or {}).get('client_token')
        self.record('Userpass login with TOTP MFA (two-step: login, then sys/mfa/validate)',
                    bool(tok) and s_bad != 200,
                    f'login returns auth.mfa_requirement (keys: {sorted(req)}); wrong code HTTP {s_bad}; '
                    f'correct code HTTP {s_ok}, token issued={bool(tok)}')
        b.call('DELETE', 'identity/mfa/login-enforcement/dashboard', r)

    def check_renew_max(self) -> None:
        b, r = self.b, self.root
        tok = self.must(*b.call('POST', 'auth/token/create', r,
                                {'policies': ['omnilink-manager'], 'ttl': '20s', 'explicit_max_ttl': '30s',
                                 'renewable': True}), what='renewable token')['auth']['client_token']
        s, body = b.call('POST', 'auth/token/renew-self', tok, {'increment': '1h'})
        ttl = (body.get('auth') or {}).get('lease_duration')
        self.record('renew-self capped by the explicit maximum TTL', s == 200 and ttl is not None and ttl <= 30,
                    f'renew HTTP {s}, lease_duration after asking 1h = {ttl}s (cap 30s); '
                    f'warnings={body.get("warnings")}')

    def check_prefix_revocation(self) -> None:
        b, r = self.b, self.root
        role_id = b.call('GET', 'auth/approle-agents/role/claude-code/role-id', r)[1]['data']['role_id']
        sid = b.call('POST', 'auth/approle-agents/role/claude-code/secret-id', r)[1]['data']['secret_id']
        tok = b.call('POST', 'auth/approle-agents/login', None, {'role_id': role_id, 'secret_id': sid})[1]['auth'][
            'client_token']
        other = self.must(*b.call('POST', 'auth/token/create', r, {'policies': ['p-alpha-ro'], 'ttl': '5m'}),
                          what='other')['auth']['client_token']
        s, _ = b.call('PUT', 'sys/leases/revoke-prefix/auth/approle-agents/login', r)
        s1, _ = b.call('GET', 'auth/token/lookup-self', tok)
        s2, _ = b.call('GET', 'auth/token/lookup-self', other)
        self.record('Prefix revocation of one auth mount\'s tokens',
                    s in (200, 204) and s1 == 403 and s2 == 200,
                    f'revoke-prefix HTTP {s}; mount token afterwards HTTP {s1}; unrelated token HTTP {s2}')

    def check_sealed(self) -> None:
        b, r = self.b, self.root
        s, _ = b.call('PUT', 'sys/seal', r)
        s_h, h = b.call('GET', 'sys/health')
        s_r, body = b.call('GET', 'secret/data/alpha/token', r)
        self.record('Sealed: health and request status codes', s_h == 503 and s_r == 503,
                    f'seal HTTP {s}; health HTTP {s_h} sealed={h.get("sealed")}; '
                    f'request HTTP {s_r} {body.get("errors")}')

    def run(self) -> list[dict]:
        self.setup()
        for check in (self.check_token_transport, self.check_health, self.check_kv, self.check_errors,
                      self.check_group_membership, self.check_membership_removal,
                      self.check_manager_self_membership, self.check_token_policies_glob,
                      self.check_lookup_identity_policies, self.check_totp_mfa,
                      self.check_renew_max, self.check_prefix_revocation, self.check_sealed):
            try:
                check()
            except Exception as exc:  # recorded, never fatal: the probe reports every item
                self.record(check.__name__, False, f'probe error: {exc}')
        return self.results


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--addr', required=True)
    ap.add_argument('--root-token', required=True, help='the dev server root token (dev servers only)')
    ap.add_argument('--json')
    args = ap.parse_args()
    backend = Backend(args.addr)
    try:
        status, health = backend.call('GET', 'sys/health')
    except urllib.error.URLError as exc:
        print(f'Cannot reach {args.addr}: {exc.reason}', file=sys.stderr)
        return 2
    if health.get('sealed'):
        print('The server is sealed. The probe seals it as its last check: start a fresh development '
              'server for each run.', file=sys.stderr)
        return 2
    version = health.get('version')
    results = Probe(backend, args.root_token).run()
    for r in results:
        label = 'INFO' if r['ok'] is None else ('PASS' if r['ok'] else 'FAIL')
        print(f'{label}  {r["item"]}\n      {r["detail"]}')
    if args.json:
        with open(args.json, 'w') as fh:
            json.dump({'addr': args.addr, 'version': version, 'results': results}, fh, indent=2)
    return 0 if all(r['ok'] is not False for r in results) else 1


if __name__ == '__main__':
    sys.exit(main())
