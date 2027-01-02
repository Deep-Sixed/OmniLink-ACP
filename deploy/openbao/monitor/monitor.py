#!/usr/bin/env python3
"""Local monitor for the OmniLink Vault backend (phase 2; design: Monitoring).

Runs on the VPS as the `openbao` user from systemd timers and PUSHES a heartbeat to an
independent external monitor (the backend has no public endpoint to probe). The
external monitor alerts by email when a heartbeat is missing or reports a problem.

  monitor.py --quick   every minute: health/sealed, disk, emergency state
  monitor.py --full    hourly: the above, plus g-* membership, policy rules,
                       certificate expiry, snapshot age

Configuration (environment, from ~/openbao/monitor.env via the systemd unit):
  MONITOR_PUSH_URL   heartbeat URL (healthchecks-style: URL on success, URL/fail on a
                     problem, with a short text body that never contains a secret)
  BAO_ADDR           default https://vault.example.com:8200
  BAO_CACERT         default ~/openbao/tls/ca.crt
  BAO_CONNECT        default 127.0.0.1
  BAO_BACKEND        openbao (default) or vault: the emergency-state check is OpenBao's
  MONITOR_ROLE_ID_FILE, MONITOR_SECRET_ID_FILE   the monitor AppRole (files, mode 0400)
  EXPECTED_MEMBERS   optional JSON file {"g-<project>-<level>": ["<principal id>", ...]}
                     (until OmniLink's grants exist; OmniLink becomes the source later)
  MONITOR_STATUS_FILE  optional: also write the result as JSON there (phase 5b.3), for the
                     OmniLink dashboard's Health page (its vault file's management.health_file).
                     Written atomically, mode 0640; never a secret, as the heartbeat.
Exit 0 when healthy, 1 on a problem (the heartbeat says which).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'scripts'))
import vault_admin as va  # noqa: E402

HOME = os.path.expanduser('~')
problems: list[str] = []
notes: list[str] = []
checks: dict = {}                    # structured results for the status file (5b.3)


def problem(msg: str) -> None:
    problems.append(msg)


def env(name: str, default: str) -> str:
    return os.environ.get(name) or default


def client(token: str = '') -> va.Client:
    return va.Client(env('BAO_ADDR', 'https://vault.example.com:8200'),
                     env('BAO_CACERT', f'{HOME}/openbao/tls/ca.crt'), env('BAO_CONNECT', '127.0.0.1'), token)


def quick(c: va.Client) -> None:
    try:
        status, body = c.call('GET', 'sys/health', token='')
    except OSError as exc:
        problem(f'backend unreachable: {exc.__class__.__name__}')
        return
    if status == 503 or body.get('sealed'):
        problem('backend SEALED: unseal with three shares')
    elif status == 501:
        problem('backend not initialized')
    elif status != 200:
        problem(f'backend health HTTP {status}')
    # OpenBao only: unauthenticated root generation must be off (an emergency left
    # half-done). Vault keeps that endpoint as it ships; the check does not apply.
    if env('BAO_BACKEND', 'openbao') == 'openbao':
        s, _ = c.call('GET', 'sys/generate-root/attempt', token='')
        if s != 405:
            problem(f'EMERGENCY STATE: unauthenticated root generation answers HTTP {s}')
    cfg = env('BAO_CONFIG', f'{HOME}/openbao/config/openbao.hcl')
    if os.path.exists(cfg + '.before-emergency'):
        problem('EMERGENCY STATE: an emergency procedure was started and not restored')
    for d in ('/srv/openbao/data', '/srv/openbao/audit', '/srv/openbao/snapshots'):
        if not os.path.isdir(d):
            problem(f'{d} missing')
            continue
        u = shutil.disk_usage(d)
        pct = 100 * u.used / u.total
        checks.setdefault('volumes', {})[d] = round(pct)
        if pct >= 90:
            problem(f'{d} {pct:.0f}% full')
        elif pct >= 75:
            notes.append(f'{d} {pct:.0f}% full')
    audit = '/srv/openbao/audit/audit.log'
    checks['audit_writable'] = not os.path.exists(audit) or os.access(audit, os.W_OK)
    if not checks['audit_writable']:
        problem('audit log not writable by openbao')


def login_monitor(c: va.Client) -> str | None:
    try:
        role_id = open(env('MONITOR_ROLE_ID_FILE', f'{HOME}/openbao/monitor/role-id')).read().strip()
        secret_id = open(env('MONITOR_SECRET_ID_FILE', f'{HOME}/openbao/monitor/secret-id')).read().strip()
    except OSError:
        problem('monitor AppRole credentials missing: full checks not run')
        return None
    s, body = c.call('POST', 'auth/approle-monitor/login', {'role_id': role_id, 'secret_id': secret_id}, token='')
    tok = (body.get('auth') or {}).get('client_token')
    if not tok:
        problem(f'monitor login failed (HTTP {s}): secret_id expired or revoked?')
    return tok


def full(c: va.Client) -> None:
    tok = login_monitor(c)
    if not tok:
        return
    m = client(tok)
    try:
        auths = va._data(m.ok('GET', 'sys/auth'))
        principal_accessors = {auths[k]['accessor'] for k in ('approle-agents/', 'approle-services/') if k in auths}
        # 404: no group exists yet, before the first add-project. The policies are checked all the same.
        groups = m.call('LIST', 'identity/group/name')[0] != 404
        names = va._data(m.ok('LIST', 'identity/group/name')).get('keys', []) if groups else []
        policies = va._data(m.ok('LIST', 'sys/policies/acl')).get('keys', [])
        expected = {}
        if os.environ.get('EXPECTED_MEMBERS'):
            expected = json.load(open(os.environ['EXPECTED_MEMBERS']))
        for g in (n for n in names if n.startswith('g-')):
            body = va._data(m.ok('GET', f'identity/group/name/{urllib.parse.quote(g)}'))
            pol = body.get('policies') or []
            base = g[2:]
            if pol != [f'p-{base}'] or f'p-{base}' not in policies:
                problem(f'group {g}: unexpected policies {pol} (not created by the administrator?)')
            members = []
            for eid in body.get('member_entity_ids') or []:
                ent = va._data(m.ok('GET', f'identity/entity/id/{urllib.parse.quote(eid)}'))
                name = ent.get('name', '')
                aliases = {a.get('mount_accessor') for a in ent.get('aliases') or []}
                if not name.startswith('principal-') or not aliases & principal_accessors:
                    # The gap phase 5c must close: a non-principal identity in a project group.
                    problem(f'NON-PRINCIPAL MEMBER in {g}: entity {name or eid}')
                members.append(name.removeprefix('principal-'))
            if body.get('member_group_ids'):
                problem(f'group {g} has nested groups')
            if expected and sorted(members) != sorted(expected.get(g, [])):
                problem(f'group {g} members {sorted(members)} differ from the expected {sorted(expected.get(g, []))}')
        for n in policies:
            if n in ('root', 'admin'):
                continue
            # A name may hold any character. One policy that cannot be read does not hide the rest.
            status, body = m.call('GET', f'sys/policies/acl/{urllib.parse.quote(n)}')
            text = va._data(body).get('policy') if status == 200 else None
            if not isinstance(text, str) or va._data(body).get('name') != n:
                problem(f'policy {n!r}: could not be read (HTTP {status})')
                continue
            problems.extend(va.lint(n, text))
    except SystemExit as exc:
        problem(f'full check error: {exc}')
    finally:
        m.call('POST', 'auth/token/revoke-self')
    crt = env('BAO_SERVER_CERT', f'{HOME}/openbao/tls/server.crt')
    if os.path.exists(crt):
        r = subprocess.run(['openssl', 'x509', '-checkend', str(30 * 86400), '-noout', '-in', crt],
                           capture_output=True)
        checks['certificate_ok_30_days'] = r.returncode == 0
        if r.returncode != 0:
            problem('TLS certificate expires within 30 days')
    snaps = [os.path.join('/srv/openbao/snapshots', f) for f in os.listdir('/srv/openbao/snapshots')] \
        if os.path.isdir('/srv/openbao/snapshots') else []
    if snaps:
        age_h = (time.time() - max(os.path.getmtime(f) for f in snaps)) / 3600
        checks['snapshot_age_hours'] = round(age_h, 1)
        if age_h > 26:
            problem(f'last snapshot {age_h:.0f} hours old')
    else:
        notes.append('no snapshot yet (backups start in phase 3)')


def write_status(mode: str) -> None:
    """The result as JSON for OmniLink's Health page (5b.3), if MONITOR_STATUS_FILE is set."""
    path = os.environ.get('MONITOR_STATUS_FILE')
    if not path:
        return
    status = {'checked_at': int(time.time()), 'mode': mode, 'ok': not problems,
              'problems': problems[:20], 'notes': notes[:20], 'checks': checks}
    temporary = f'{path}.{os.getpid()}.tmp'
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        with os.fdopen(fd, 'w') as handle:
            json.dump(status, handle)
        os.replace(temporary, path)
    except OSError as exc:
        print(f'status file not written: {exc}', file=sys.stderr)


def push(mode: str) -> None:
    url = os.environ.get('MONITOR_PUSH_URL')
    text = (f'omnilink-vault {mode}: ' + ('OK' if not problems else 'PROBLEM') + '\n'
            + '\n'.join(problems + [f'note: {n}' for n in notes]))
    print(text)
    if not url:
        print('(MONITOR_PUSH_URL not set: nothing pushed)', file=sys.stderr)
        return
    target = url if not problems else url.rstrip('/') + '/fail'
    try:
        urllib.request.urlopen(urllib.request.Request(target, data=text.encode()[:10000], method='POST'), timeout=10)
    except OSError as exc:
        print(f'heartbeat push failed: {exc}', file=sys.stderr)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--quick', action='store_true')
    ap.add_argument('--full', action='store_true')
    a = ap.parse_args()
    c = client()
    quick(c)
    if a.full:
        full(c)
    write_status('full' if a.full else 'quick')
    push('full' if a.full else 'quick')
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
