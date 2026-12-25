"""OmniLink Vault, phase 5c.2: ``omnilink vault`` and the ``jarvis-secret`` wrapper
(docs/openbao-phase-5c-plan.md).

End to end, on OpenBao and HashiCorp Vault: the secrets API (5c.1) listens on
loopback, provisioned as in test_vault_secrets_api, and the commands run as
subprocesses, as scripts run them. ``jarvis-secret``'s output and exit codes are those
of Deep-Sixed/Nexus ``scripts/jarvis-secret`` and ``keepass_batch.py`` at ``1ee2d52``.
"""
import asyncio
import contextlib
import json
import os
import socket
import stat
import sys
from pathlib import Path

import pytest

from omnilink import vault
from omnilink.management import bind
from omnilink.secrets_api import Access, serve

from test_front import Setup
from test_vault_secrets_api import server  # noqa: F401  (the module-scoped, provisioned backend)

SRC = str(Path(__file__).resolve().parents[1] / 'src')
# Every character jarvis-secret's escaping is about, plus a backquote and a quote.
AWKWARD = 'a"b$c`d\\e \'f$(id)'
NEW = 'cli-written-secret-value'


class CLI:
    def __init__(self, tmp_path, port, setup, runtime):
        self.home, self.port, self.setup, self.runtime = tmp_path / 'home', port, setup, runtime
        self.bin = tmp_path / 'bin'
        self.bin.mkdir()
        for name, entry in (('omnilink', 'from omnilink.cli import main; main()'),
                            ('jarvis-secret', 'from omnilink.vault_cli import jarvis_entry; jarvis_entry()')):
            path = self.bin / name
            path.write_text(f'#!{sys.executable}\nimport sys; sys.path.insert(0, {SRC!r})\n{entry}\n')
            path.chmod(0o755)
        self.outputs = []

    def env(self):
        env = {k: v for k, v in os.environ.items() if k not in ('DBUS_SESSION_BUS_ADDRESS', 'JARVIS_SECRET')}
        return {**env, 'OMNILINK_VAULT_HOME': str(self.home), 'PATH': f'{self.bin}:{env["PATH"]}'}

    async def run(self, *argv, stdin=None, program='omnilink'):
        argv = [str(self.bin / program), *(('vault',) if program == 'omnilink' else ()), *argv]
        return await self.exec(argv, stdin)

    async def exec(self, argv, stdin=None):
        process = await asyncio.create_subprocess_exec(
            *argv, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            env=self.env())
        out, err = await asyncio.wait_for(process.communicate(stdin.encode() if stdin is not None else b''), 60)
        result = (process.returncode, out.decode(), err.decode())
        self.outputs.append(result)
        return result

    async def jarvis(self, *argv):
        return await self.run(*argv, program='jarvis-secret')

    async def login(self, token=None):
        return await self.run('login', '--url', f'http://127.0.0.1:{self.port}', '--store', 'file',
                              stdin=(token or self.setup.alice) + '\n')

    def audit(self):
        return [(e['kind'], e['principal_id'], json.loads(e['detail']))
                for e in self.runtime.registry.audit.events() if e['kind'].startswith('vault.')]


@contextlib.asynccontextmanager
async def cli(server, tmp_path, *, login=True):  # noqa: F811
    vault.configure(server.config())
    setup = Setup(tmp_path)
    setup.write(setup.config())
    try:
        async with setup.runtime() as runtime:
            access = Access(runtime.store, runtime.registry)
            for principal in ('alice', 'bob'):
                mount, role_id, secret_id = server.logins[principal]
                access.set_identity(principal, mount, role_id, secret_id, set_by='test')
            access.grant('alice', 'secret/qg/', ['read', 'list', 'write', 'delete'], created_by='test')
            for name, target in (('QG_API', 'secret/qg/api#token'), ('QG_DB', 'secret/qg/db/main#token'),
                                 ('QG_AWKWARD', 'secret/qg/awkward#token'), ('QG_ABSENT', 'secret/qg/absent#token'),
                                 ('OTHER_API', 'secret/other/api#token')):
                access.name(name, target)
            server.api('POST', 'secret/data/qg/awkward', {'data': {'token': AWKWARD}})
            sock = bind(0)
            port = sock.getsockname()[1]
            task = asyncio.create_task(serve(runtime, sock))
            for _ in range(100):
                with contextlib.suppress(OSError), socket.create_connection(('127.0.0.1', port), 0.2):
                    break
                await asyncio.sleep(0.05)
            c = CLI(tmp_path, port, setup, runtime)
            c.access = access
            try:
                if login:
                    assert (await c.login())[0] == 0
                yield c
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
                # No value and no token in any message the commands wrote to stderr.
                for _, _, err in c.outputs:
                    for secret in (AWKWARD, NEW, 'qg-api-value', 'qg-db-value', setup.alice, setup.bob):
                        assert secret not in err
    finally:
        vault.configure(None)


async def test_login_keeps_the_token_in_a_0400_file(server, tmp_path):  # noqa: F811
    async with cli(server, tmp_path, login=False) as c:
        assert (await c.run('status', 'QG_API')) == \
            (1, '', 'ERROR: not logged in: run `omnilink vault login --url URL`\n')
        code, out, err = await c.login('not-a-token')
        assert code == 1 and err == 'ERROR: the token was refused: run `omnilink vault login`\n'
        assert not (c.home / 'token').exists()
        code, out, err = await c.login()
        assert code == 0 and 'as alice' in out and c.setup.alice not in out + err
        token = c.home / 'token'
        assert stat.S_IMODE(token.stat().st_mode) == 0o400 and stat.S_IMODE(c.home.stat().st_mode) == 0o700
        assert token.read_text() == c.setup.alice
        assert json.loads((c.home / 'config.json').read_text()) == \
            {'url': f'http://127.0.0.1:{c.port}', 'store': 'file'}
        assert (await c.run('status', 'QG_API'))[0] == 0
        assert (await c.login())[0] == 0                         # again: replaced, not refused
        token.chmod(0o440)
        assert (await c.run('status', 'QG_API'))[0:2] == (1, '')
        token.chmod(0o400)
        assert (await c.run('logout')) == (0, 'logged out\n', '')
        assert not token.exists() and (await c.run('status', 'QG_API'))[0] == 1
        # Never over plain http off loopback, never a token as an argument.
        assert (await c.run('login', '--url', 'http://192.0.2.1:8720', stdin='x'))[0] == 2
        assert (await c.run('login', '--url', f'http://127.0.0.1:{c.port}', '--token', 'x'))[0] == 2


@pytest.mark.parametrize('program', ['jarvis-secret', 'omnilink'])
async def test_jarvis_secret_commands_keep_their_output_and_exit_codes(server, tmp_path, program):  # noqa: F811
    async with cli(server, tmp_path) as c:
        run = (lambda *a: c.jarvis(*a)) if program == 'jarvis-secret' else (lambda *a: c.run(*a))
        assert await run('status', 'QG_API') == (0, 'QG_API=PRESENT\n', '')
        assert await run('status', 'QG_ABSENT') == (0, 'QG_ABSENT=MISSING\n', '')
        assert await run('get', 'QG_API') == (0, 'qg-api-value\n', '')
        assert await run('get', 'QG_AWKWARD') == (0, AWKWARD + '\n', '')
        assert await run('get', 'QG_ABSENT') == (1, '', 'ERROR: secret missing: QG_ABSENT\n')
        # Unmapped and ungranted names fail as an unapproved name does.
        for name in ('NOT_MAPPED', 'OTHER_API', 'secret/other/api#token', 'bad-name'):
            for command in ('status', 'get', 'export-env'):
                if command == 'export-env' and name.startswith('secret/'):
                    continue                                   # not a variable name: a usage error, below
                assert await run(command, name) == (1, '', f'ERROR: secret name is not approved: {name}\n'), \
                    (command, name)
            assert await run('batch-status', 'QG_API', name) == \
                (1, '', f'ERROR: secret name is not approved: {name}\n')
        assert await run('batch-status', 'QG_API', 'QG_ABSENT', 'QG_DB') == \
            (0, 'QG_API=PRESENT\nQG_ABSENT=MISSING\nQG_DB=PRESENT\n', '')
        code, out, err = await run('batch-export', 'QG_API', 'QG_ABSENT', 'QG_AWKWARD')
        assert code == 0 and err == ''
        assert out.splitlines()[0] == 'export QG_API="qg-api-value"' and len(out.splitlines()) == 2  # missing: omitted
        # What the runtime loader does: eval the lines, then the variables hold the values.
        script = f'eval "$1"; printf "%s\\n%s" "$QG_API" "$QG_AWKWARD"'
        assert await c.exec(['bash', '-c', script, 'bash', out]) == (0, f'qg-api-value\n{AWKWARD}', '')
        # export-env reads nothing now; evaluating the line reads it through the same command.
        code, line, err = await run('export-env', 'QG_AWKWARD')
        self = str(c.bin / program) + ('" vault' if program == 'omnilink' else '"')
        assert (code, err) == (0, '') and line == f'export QG_AWKWARD="$("{self} get QG_AWKWARD)"\n'
        assert await c.exec(['bash', '-c', f'{line.strip()}; printf %s "$QG_AWKWARD"']) == (0, AWKWARD, '')
        # Usage errors exit 2.
        assert (await run('export-env', 'secret/qg/api#token'))[0:2] == (2, '')
        for argv in ((), ('status',), ('get', 'A', 'B'), ('batch-status',), ('nothing', 'A')):
            code, out, err = await run(*argv)
            assert code == 2 and out == '', argv
        if program == 'jarvis-secret':
            assert (await run())[2].startswith('Usage:\n  jarvis-secret status SECRET_NAME\n')
        interfaces = {d.get('vault_interface') for _, _, d in c.audit() if 'vault_interface' in d}
        assert interfaces == {'jarvis-secret' if program == 'jarvis-secret' else 'cli'}


async def test_exit_78_when_sealed_or_unreachable(server, tmp_path):  # noqa: F811
    async with cli(server, tmp_path) as c:
        # The backend unreachable from OmniLink (as when sealed or stopped): 503, then 78.
        config = server.config()
        vault.configure(vault.VaultConfig.parse({
            'address': 'https://127.0.0.1:9', 'ca_file': config.ca_file, 'server_name': config.server_name,
            'approle': {'role_id_file': config.role_id_file, 'secret_id_file': config.secret_id_file},
            'timeout_seconds': 2}))
        for argv in (('get', 'QG_API'), ('status', 'QG_API'), ('batch-export', 'QG_API')):
            code, out, err = await c.jarvis(*argv)
            assert (code, out) == (78, '') and err.startswith('FATAL: '), argv
        vault.configure(server.config())
        assert (await c.jarvis('get', 'QG_API'))[0] == 0
    (tmp_path / 'stopped').mkdir()
    async with cli(server, tmp_path / 'stopped') as c:
        settings = json.loads((c.home / 'config.json').read_text())
        settings['url'] = 'http://127.0.0.1:9'                    # OmniLink itself unreachable
        (c.home / 'config.json').write_text(json.dumps(settings))
        assert await c.run('get', 'QG_API') == (78, '', 'FATAL: OmniLink is unreachable; retry later\n')


async def test_run_passes_values_only_to_the_command(server, tmp_path):  # noqa: F811
    async with cli(server, tmp_path) as c:
        check = ('import os, sys; ok = os.environ["QG_API"] == "qg-api-value" and os.environ["DB"] == '
                 f'"qg-db-value" and os.environ["QG_AWKWARD"] == {AWKWARD!r}; print("ok" if ok else "wrong"); '
                 'sys.exit(7)')
        result = await c.run('run', '--name', 'QG_API', '--name', 'DB=secret/qg/db/main', '--name', 'QG_AWKWARD',
                             '--', sys.executable, '-c', check)
        assert result == (7, 'ok\n', '')                             # the command's own exit code and output
        # Anything missing or not approved: nothing runs.
        marker = tmp_path / 'ran'
        for names, message in ((('QG_ABSENT',), 'ERROR: secret missing: QG_ABSENT\n'),
                               (('QG_API', 'OTHER_API'), 'ERROR: secret name is not approved: OTHER_API\n')):
            argv = [x for n in names for x in ('--name', n)]
            assert await c.run('run', *argv, '--', 'touch', str(marker)) == (1, '', message)
            assert not marker.exists()
        assert (await c.run('run', '--', 'true'))[0] == 2
        assert (await c.run('run', '--name', 'secret/qg/api', '--', 'true'))[0] == 2   # not a variable name
        reads = [d for k, p, d in c.audit() if k == 'vault.secret_read' and d['vault_reason'] == 'ok']
        assert len(reads) == 3


async def test_set_reads_stdin_or_a_file_with_check_and_set(server, tmp_path):  # noqa: F811
    async with cli(server, tmp_path) as c:
        name = 'secret/qg/cli/written#token'
        assert await c.run('set', name, stdin=NEW + '\n') == \
            (1, '', f'ERROR: secret missing: {name} (use --create for a new secret)\n')
        assert await c.run('set', name, '--create', stdin=NEW + '\n') == (0, f'{name} version 1\n', '')
        assert server.api('GET', 'secret/data/qg/cli/written')['data']['data'] == {'token': NEW}
        assert await c.run('set', name, '--create', stdin='x') == \
            (1, '', f'ERROR: {name} already exists: omit --create to write a new version\n')
        source = tmp_path / 'value'
        source.write_text(NEW + '-2\n')
        assert await c.run('set', name, '--from-file', str(source)) == (0, f'{name} version 2\n', '')
        assert await c.run('get', name) == (0, NEW + '-2\n', '')
        # Never a value as an argument; never an empty value.
        code, out, err = await c.run('set', name, NEW + '-3')
        assert code == 2 and out == '' and NEW + '-3' not in err
        assert await c.run('set', name, stdin='\n') == (1, '', 'ERROR: the value is empty\n')
        assert (await c.run('set', 'secret/other/x#token', '--create', stdin='v'))[0:2] == (1, '')
        code, out, _ = await c.run('meta', name)
        assert code == 0 and f'name={name}\nversion=2\nversions=1,2\n' in out and NEW not in out
        assert sorted((await c.run('list', 'secret/qg/'))[1].splitlines()) == \
            ['secret/qg/api', 'secret/qg/awkward', 'secret/qg/cli/', 'secret/qg/db/']
        assert await c.run('delete', name) == (0, f'{name} deleted (the owner can recover it)\n', '')
        assert await c.run('get', name) == (1, '', f'ERROR: secret missing: {name}\n')
        assert await c.run('list', 'secret/other/') == (1, '', 'ERROR: not allowed\n')


async def test_limits_suspension_and_the_kill_switch(server, tmp_path):  # noqa: F811
    async with cli(server, tmp_path) as c:
        c.access.limits('alice', 3, 0)
        assert (await c.jarvis('batch-status', 'QG_API', 'QG_DB', 'QG_ABSENT'))[0] == 0     # 3 names: 3 reads
        assert await c.jarvis('status', 'QG_API') == \
            (1, '', 'ERROR: too many requests: the hourly limit is reached\n')
        c.access.limits('alice', 100, 0)
        c.access.suspend(None, True)
        assert await c.jarvis('get', 'QG_API') == (1, '', 'ERROR: vault access is suspended for this principal\n')
        c.access.suspend(None, False)
        assert (await c.jarvis('get', 'QG_API'))[0] == 0


# -- socket-free offline unit tests (N3, N5) ---------------------------------------------------------------

def test_token_file_and_directory_permissions_are_strict_offline(tmp_path, monkeypatch):
    """N3 & N5: store_token/load_token enforce exact 0700 directory and 0400 token file modes,
    rejecting 0600/0700/0440 token files and non-0700 or symlinked home directories without sockets."""
    from omnilink import vault_cli

    vault_home = tmp_path / 'vault-home'
    monkeypatch.setenv('OMNILINK_VAULT_HOME', str(vault_home))
    settings = {'url': 'http://127.0.0.1:8720', 'store': 'file'}
    assert vault_cli.store_token(settings, 'secret-cli-token', 'file') == 'file'
    token_path = vault_home / 'token'
    assert stat.S_IMODE(os.stat(vault_home).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(token_path).st_mode) == 0o400
    assert vault_cli.load_token(settings) == 'secret-cli-token'

    for bad_mode in (0o600, 0o700, 0o440, 0o644):
        token_path.chmod(bad_mode)
        with pytest.raises(vault_cli.Exit) as exc:
            vault_cli.load_token(settings)
        assert exc.value.code == 1 and '0400' in exc.value.message, oct(bad_mode)
    token_path.chmod(0o400)

    for bad_dir_mode in (0o750, 0o755, 0o711):
        vault_home.chmod(bad_dir_mode)
        with pytest.raises(vault_cli.Exit) as exc:
            vault_cli.load_token(settings)
        assert exc.value.code == 1 and '0700' in exc.value.message, oct(bad_dir_mode)
    vault_home.chmod(0o700)
    assert vault_cli.load_token(settings) == 'secret-cli-token'

    link_home = tmp_path / 'vault-link'
    link_home.symlink_to(vault_home)
    monkeypatch.setenv('OMNILINK_VAULT_HOME', str(link_home))
    with pytest.raises(vault_cli.Exit) as exc:
        vault_cli.load_token(settings)
    assert exc.value.code == 1 and '0700' in exc.value.message


def test_vault_cli_and_jarvis_secret_commands_offline(tmp_path, monkeypatch, capsys):
    """N5: socket-free unit coverage of omnilink vault and jarvis-secret dispatch, exit 78,
    usage errors (exit 2), and no-shell execvpe for `run`."""
    from omnilink import vault_cli

    vault_home = tmp_path / 'vault-home'
    monkeypatch.setenv('OMNILINK_VAULT_HOME', str(vault_home))
    settings = {'url': 'http://127.0.0.1:8720', 'store': 'file'}
    vault_cli.store_token(settings, 'tok-offline', 'file')
    (vault_home / 'config.json').write_text(json.dumps(settings))

    class _FakeClient:
        mode = 'ok'

        def __init__(self, settings, interface, token=None):
            self.interface = interface
            self.token = token if token is not None else vault_cli.load_token(settings)

        def close(self):
            pass

        def call(self, operation, body):
            if self.mode == 'sealed':
                raise vault_cli.unavailable()
            if operation == 'status':
                out = {}
                for n in body['names']:
                    out[n] = {'outcome': 'ok'} if n == 'QG_API' else (
                        {'outcome': 'missing'} if n == 'QG_ABSENT' else {'outcome': 'not_mapped'})
                return {'names': out}
            if operation == 'get':
                out = {}
                for n in body['names']:
                    if n == 'QG_API':
                        out[n] = {'outcome': 'ok', 'value': 'val-123'}
                    elif n == 'QG_ABSENT':
                        out[n] = {'outcome': 'missing'}
                    else:
                        out[n] = {'outcome': 'not_mapped'}
                return {'names': out}
            raise AssertionError(f'unexpected op: {operation}')

    monkeypatch.setattr(vault_cli, 'Client', _FakeClient)

    assert vault_cli.jarvis_main(['status', 'QG_API']) == 0
    assert capsys.readouterr().out == 'QG_API=PRESENT\n'

    assert vault_cli.jarvis_main(['get', 'QG_API']) == 0
    assert capsys.readouterr().out == 'val-123\n'

    assert vault_cli.jarvis_main(['batch-status', 'QG_API', 'QG_ABSENT']) == 0
    assert capsys.readouterr().out == 'QG_API=PRESENT\nQG_ABSENT=MISSING\n'

    assert vault_cli.jarvis_main(['export-env', 'QG_API']) == 0
    assert capsys.readouterr().out.startswith('export QG_API="$(')

    assert vault_cli.jarvis_main(['status', 'UNKNOWN']) == 1
    assert 'secret name is not approved: UNKNOWN' in capsys.readouterr().err

    assert vault_cli.jarvis_main([]) == 2
    assert capsys.readouterr().err.startswith('Usage:\n')

    captured = {}

    def _fake_execvpe(cmd, argv, env):
        captured.update(cmd=cmd, argv=argv, env=env)
        raise SystemExit(0)

    monkeypatch.setattr(os, 'execvpe', _fake_execvpe)
    with pytest.raises(SystemExit) as ran:
        vault_cli.main(['run', '--name', 'QG_API', '--', 'env', 'arg with space'])
    assert ran.value.code == 0
    assert captured['cmd'] == 'env' and captured['argv'] == ['env', 'arg with space']
    assert captured['env']['QG_API'] == 'val-123'

    _FakeClient.mode = 'sealed'
    assert vault_cli.jarvis_main(['status', 'QG_API']) == vault_cli.SEALED == 78
    assert capsys.readouterr().err.startswith('FATAL: ')


async def test_a_held_operation_says_so_and_runs_once_approved(server, tmp_path):  # noqa: F811
    """5c.4: exit 1 with a message that names the hold; approved, the same command runs once."""
    from omnilink.secrets_api import shared
    async with cli(server, tmp_path) as c:
        c.access.grant('alice', 'secret/qg/', ['read', 'list'], approval='reads', created_by='test')
        for program in ('jarvis-secret', 'omnilink'):
            assert await c.run('get', 'QG_API', program=program) == \
                (1, '', 'ERROR: approval required (held for the owner): QG_API\n'), program
        approvals = shared(c.runtime).approvals
        (entry,) = approvals.pending()                                  # both: the same operation, held once
        assert entry['interface'] == 'jarvis-secret' and entry['target'] == 'secret/qg/api#token'
        approvals.decide(entry['id'], 'approve', entry['review'], admin_id='root')
        assert await c.jarvis('get', 'QG_API') == (0, 'qg-api-value\n', '')
        assert (await c.jarvis('get', 'QG_API'))[0] == 1               # released once
