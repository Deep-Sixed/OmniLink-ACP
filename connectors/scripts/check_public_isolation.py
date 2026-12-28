#!/usr/bin/env python3
"""CG-1b: Public/private isolation and artifact leak gate for OmniLink-ACP.

Checks:
1. Schema parity between ``connectors/spec/v1/manifest.schema.json`` and
   ``src/omnilink/connector_schemas/v1/manifest.schema.json``.
2. ``.gitignore`` excludes local secret/backup directories (``*.credentials/``,
   ``*.delegations/``, ``*.backups/``).
3. ``pyproject.toml`` keeps ``wheel.packages = ["src/omnilink"]`` and excludes ``deploy/``
   from ``sdist``.
4. Release & CI workflow origin checks:
   - Any workflow publishing/releasing public artifacts enforces
     ``github.repository == 'Deep-Sixed/OmniLink-ACP'``.
   - ``.github/workflows/ci.yml`` runs ``check_public_isolation.py`` on built artifacts.
   - Optional ``--check-origin`` verifies ``GITHUB_REPOSITORY == 'Deep-Sixed/OmniLink-ACP'``.
5. Repository hygiene: no ``deploy/`` files outside public ``deploy/openbao/`` test
   helpers; no forbidden runtime secret or ``.env*`` (including ``.envrc``) files in
   ``connectors/``; content scan of ALL non-binary files (including extensionless files)
   for token literals, private keys, wildcard redirect hosts, and non-placeholder private
   identifiers.
6. Artifact hygiene (when ``--dist`` is supplied):
   - Core wheel (``*.whl``) contains ONLY ``omnilink/`` and ``omnilink_acp-*``.
   - Source tarball (``*.tar.gz``) contains zero ``deploy/`` paths, zero root or nested
     ``.env*`` / key / DB files, and passes content scanning across ALL non-binary members
     (including extensionless files and ``tests/``).
7. ``--self-test`` proves via synthetic fault-injected trees, workflows, and archives that
   every leak class is detected and fails the gate.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from pathlib import Path

EXPECTED_REPOSITORY = "Deep-Sixed/OmniLink-ACP"
FORBIDDEN_SUFFIXES = (".db", ".sqlite", ".sqlite3", ".pem", ".key")
FORBIDDEN_DIR_SUFFIXES = (".credentials", ".delegations", ".backups")
ALLOWED_REPO_DEPLOY_PREFIX = "deploy/openbao/"
MAX_TEXT_SCAN_BYTES = 2 * 1024 * 1024

TOKEN_RE = re.compile(r"\b(?:omla|omlo|omlr)_[A-Za-z0-9_-]{8,}\b")
ALLOWED_TEST_TOKEN_PLACEHOLDERS = frozenset({"omla_not-a-real-token"})
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:[A-Z ]* )?PRIVATE KEY-----")
SYNTHETIC_GUARDRAIL_KEY_SNIPPET = "'-----BEGIN " + "RSA PRIVATE KEY-----\\nMIIEow' + 'A' * 64"
TAILNET_HOST_RE = re.compile(r"\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.ts\.net\b", re.I)
USER_HOME_PATH_RE = re.compile(
    r"(?:/Users/([A-Za-z0-9._-]+)/|/home/([A-Za-z0-9._-]+)/|C:\\Users\\([A-Za-z0-9._-]+)\\)"
)
PLACEHOLDER_HOME_USERS = frozenset({"u", "user", "example", "runner", "ubuntu", "nobody"})
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
PLACEHOLDER_EMAIL_DOMAINS = frozenset({"example.com", "example.org", "example.net", "users.noreply.github.com"})
RFC1918_RE = re.compile(
    r"\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
)
RELEASE_WORKFLOW_MARKERS = (
    "pypa/gh-action-pypi-publish",
    "twine upload",
    "gh release create",
    "actions/upload-release-asset",
    "softprops/action-gh-release",
)


def _normalize_rel_posix(rel_posix: str) -> str:
    """Normalize a relative archive/repo path without stripping leading dots of dotfiles (e.g. ``.env``)."""
    clean = rel_posix.replace("\\", "/")
    while clean.startswith("./"):
        clean = clean[2:]
    clean = clean.lstrip("/")
    return clean


def _is_forbidden_path(rel_posix: str, *, allow_openbao_deploy: bool) -> str | None:
    clean = _normalize_rel_posix(rel_posix)
    parts = [p for p in clean.split("/") if p]
    if not parts:
        return None
    if parts[0] == "deploy":
        if not (allow_openbao_deploy and clean.startswith(ALLOWED_REPO_DEPLOY_PREFIX)):
            return f"forbidden deploy path: {clean}"
    for part in parts[:-1]:
        if any(part.endswith(suf) for suf in FORBIDDEN_DIR_SUFFIXES):
            return f"forbidden secret/backup directory in path: {clean}"
    name = parts[-1]
    if name.startswith(".env"):
        return f"forbidden dotenv file: {clean}"
    if any(name.endswith(suf) for suf in FORBIDDEN_SUFFIXES):
        return f"forbidden runtime/key file: {clean}"
    return None


def _decode_text_bytes(raw: bytes) -> str | None:
    """Decode any non-binary UTF-8 content (regardless of file extension)."""
    if len(raw) > MAX_TEXT_SCAN_BYTES or b"\x00" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _scan_text(label: str, text: str, *, is_manifest: bool = False,
               check_private_ids: bool = True, check_rfc1918: bool = False) -> list[str]:
    findings: list[str] = []
    for m in TOKEN_RE.finditer(text):
        if m.group(0) not in ALLOWED_TEST_TOKEN_PLACEHOLDERS:
            findings.append(f"{label}: contains OmniLink token literal")
            break
    for m in PRIVATE_KEY_RE.finditer(text):
        line_start = text.rfind("\n", 0, m.start()) + 1
        line_end = text.find("\n", m.end())
        line = text[line_start:(len(text) if line_end == -1 else line_end)]
        if label.endswith(":tests/test_guardrail_policies.py") and SYNTHETIC_GUARDRAIL_KEY_SNIPPET in line:
            continue
        findings.append(f"{label}: contains private key header")
        break
    if check_private_ids:
        if TAILNET_HOST_RE.search(text):
            findings.append(f"{label}: contains non-placeholder tailnet hostname (*.ts.net)")
        for m in USER_HOME_PATH_RE.finditer(text):
            username = (m.group(1) or m.group(2) or m.group(3) or "").lower()
            if username not in PLACEHOLDER_HOME_USERS:
                findings.append(f"{label}: contains absolute user home path")
                break
        for m in EMAIL_RE.finditer(text):
            domain = m.group(1).lower()
            if domain not in PLACEHOLDER_EMAIL_DOMAINS:
                findings.append(f"{label}: contains non-placeholder email domain ({domain})")
                break
    if check_rfc1918 and RFC1918_RE.search(text):
        findings.append(f"{label}: contains non-placeholder RFC 1918 private IP address")
    if is_manifest:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            findings.append(f"{label}: invalid JSON ({exc})")
            return findings
        if isinstance(data, dict):
            for field in ("canonical_redirect_uris", "canonical_redirect_hosts", "client_metadata_hosts"):
                vals = data.get(field)
                if isinstance(vals, list) and any(isinstance(v, str) and "*" in v for v in vals):
                    findings.append(f"{label}: wildcard redirect/metadata host in {field}")
    return findings


def scan_workflows(repo_root: Path, *, expected_repo: str = EXPECTED_REPOSITORY,
                   env_repository: str | None = None) -> list[str]:
    """Verify public release origin guards and CI execution of CG-1b."""
    findings: list[str] = []
    if env_repository is not None and env_repository != expected_repo:
        findings.append(
            f"release origin mismatch: GITHUB_REPOSITORY={env_repository!r}, expected {expected_repo!r}"
        )

    wf_dir = repo_root / ".github" / "workflows"
    if not wf_dir.is_dir():
        findings.append("missing .github/workflows directory")
        return findings

    ci_has_gate = False
    origin_guard_single = f"github.repository == '{expected_repo}'"
    origin_guard_double = f'github.repository == "{expected_repo}"'
    for wf in sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))):
        rel = wf.relative_to(repo_root).as_posix()
        text = wf.read_text(encoding="utf-8")
        if "check_public_isolation.py" in text:
            ci_has_gate = True
        lower = text.lower()
        is_release = any(marker in lower for marker in RELEASE_WORKFLOW_MARKERS)
        if is_release and origin_guard_single not in text and origin_guard_double not in text:
            findings.append(f"{rel}: release/publish workflow missing repository origin guard ({origin_guard_single})")

    if not ci_has_gate:
        findings.append(".github/workflows: CI workflow does not invoke connectors/scripts/check_public_isolation.py")
    return findings


def scan_repository(repo_root: Path, *, expected_repo: str = EXPECTED_REPOSITORY,
                    env_repository: str | None = None) -> list[str]:
    findings: list[str] = []

    spec_schema = repo_root / "connectors" / "spec" / "v1" / "manifest.schema.json"
    pkg_schema = repo_root / "src" / "omnilink" / "connector_schemas" / "v1" / "manifest.schema.json"
    if not spec_schema.is_file():
        findings.append("missing connectors/spec/v1/manifest.schema.json")
    if not pkg_schema.is_file():
        findings.append("missing src/omnilink/connector_schemas/v1/manifest.schema.json")
    if spec_schema.is_file() and pkg_schema.is_file():
        if spec_schema.read_bytes() != pkg_schema.read_bytes():
            findings.append("manifest.schema.json mismatch between connectors/spec/v1 and src/omnilink/connector_schemas/v1")

    gitignore = repo_root / ".gitignore"
    if gitignore.is_file():
        lines = {line.strip() for line in gitignore.read_text(encoding="utf-8").splitlines()}
        for required in ("*.credentials/", "*.delegations/", "*.backups/"):
            if required not in lines:
                findings.append(f".gitignore missing required exclusion: {required}")
    else:
        findings.append("missing .gitignore")

    pyproject = repo_root / "pyproject.toml"
    if pyproject.is_file():
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        wheel_pkgs = data.get("tool", {}).get("hatch", {}).get("build", {}).get("targets", {}).get("wheel", {}).get("packages")
        if wheel_pkgs != ["src/omnilink"]:
            findings.append(f"unexpected wheel.packages in pyproject.toml: {wheel_pkgs!r}")
        sdist_inc = data.get("tool", {}).get("hatch", {}).get("build", {}).get("targets", {}).get("sdist", {}).get("only-include", [])
        if any(str(x).startswith("deploy") for x in sdist_inc):
            findings.append("pyproject.toml sdist.only-include must not include deploy/")
    else:
        findings.append("missing pyproject.toml")

    findings.extend(scan_workflows(repo_root, expected_repo=expected_repo, env_repository=env_repository))

    deploy_dir = repo_root / "deploy"
    if deploy_dir.is_dir():
        for path in sorted(deploy_dir.rglob("*")):
            if path.is_file():
                rel = path.relative_to(repo_root).as_posix()
                err = _is_forbidden_path(rel, allow_openbao_deploy=True)
                if err:
                    findings.append(err)

    connectors_dir = repo_root / "connectors"
    if connectors_dir.is_dir():
        for path in sorted(connectors_dir.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(repo_root).as_posix()
            err = _is_forbidden_path(rel, allow_openbao_deploy=False)
            if err:
                findings.append(err)
                continue
            text = _decode_text_bytes(path.read_bytes())
            if text is None:
                continue
            is_scanner = rel == "connectors/scripts/check_public_isolation.py"
            findings.extend(_scan_text(
                rel, text,
                is_manifest=(path.name == "manifest.json"),
                check_private_ids=(not is_scanner),
                check_rfc1918=(not is_scanner),
            ))

    return findings


def scan_wheel(wheel_path: Path) -> list[str]:
    findings: list[str] = []
    with zipfile.ZipFile(wheel_path) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = _normalize_rel_posix(info.filename)
            top = name.split("/", 1)[0]
            if not (top == "omnilink" or top.startswith("omnilink_acp-")):
                findings.append(f"{wheel_path.name}: unexpected top-level wheel entry {name}")
            err = _is_forbidden_path(name, allow_openbao_deploy=False)
            if err:
                findings.append(f"{wheel_path.name}: {err}")
                continue
            text = _decode_text_bytes(zf.read(info.filename))
            if text is None:
                continue
            findings.extend(_scan_text(
                f"{wheel_path.name}:{name}", text,
                is_manifest=(Path(name).name == "manifest.json"),
                check_private_ids=True,
                check_rfc1918=False,
            ))
    return findings


def scan_sdist(sdist_path: Path) -> list[str]:
    findings: list[str] = []
    with tarfile.open(sdist_path, "r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            norm = _normalize_rel_posix(member.name)
            # Strip top-level package directory (<name>-<version>/...) when present.
            parts = norm.split("/", 1)
            rel = parts[1] if len(parts) == 2 else norm
            err = _is_forbidden_path(rel, allow_openbao_deploy=False)
            if err:
                findings.append(f"{sdist_path.name}: {err}")
                continue
            extracted = tf.extractfile(member)
            if extracted is None:
                continue
            text = _decode_text_bytes(extracted.read())
            if text is None:
                continue
            is_test = rel.startswith("tests/")
            is_scanner = rel == "connectors/scripts/check_public_isolation.py"
            findings.extend(_scan_text(
                f"{sdist_path.name}:{rel}", text,
                is_manifest=(Path(rel).name == "manifest.json"),
                check_private_ids=(not is_test and not is_scanner),
                check_rfc1918=False,
            ))
    return findings


def scan_dist(dist_dir: Path) -> list[str]:
    findings: list[str] = []
    wheels = sorted(dist_dir.glob("*.whl"))
    sdists = sorted(dist_dir.glob("*.tar.gz"))
    if not wheels:
        findings.append(f"{dist_dir}: no wheel (*.whl) found")
    if not sdists:
        findings.append(f"{dist_dir}: no sdist (*.tar.gz) found")
    for whl in wheels:
        findings.extend(scan_wheel(whl))
    for sdist in sdists:
        findings.extend(scan_sdist(sdist))
    return findings


def _make_clean_repo(root: Path) -> None:
    (root / "connectors" / "spec" / "v1").mkdir(parents=True)
    (root / "src" / "omnilink" / "connector_schemas" / "v1").mkdir(parents=True)
    (root / ".github" / "workflows").mkdir(parents=True)
    schema = b'{"type": "object"}\n'
    (root / "connectors" / "spec" / "v1" / "manifest.schema.json").write_bytes(schema)
    (root / "src" / "omnilink" / "connector_schemas" / "v1" / "manifest.schema.json").write_bytes(schema)
    (root / ".gitignore").write_text("*.credentials/\n*.delegations/\n*.backups/\n", encoding="utf-8")
    (root / "pyproject.toml").write_text(
        '[tool.hatch.build.targets.wheel]\npackages = ["src/omnilink"]\n'
        '[tool.hatch.build.targets.sdist]\nonly-include = ["src", "tests", "docs", "pyproject.toml"]\n',
        encoding="utf-8",
    )
    (root / ".github" / "workflows" / "ci.yml").write_text(
        "name: ci\njobs:\n  test:\n    steps:\n      - run: python connectors/scripts/check_public_isolation.py --dist dist\n",
        encoding="utf-8",
    )


def _write_sdist(path: Path, entries: dict[str, bytes]) -> None:
    with tarfile.open(path, "w:gz") as tf:
        for rel, payload in entries.items():
            info = tarfile.TarInfo(rel)
            info.size = len(payload)
            tf.addfile(info, io.BytesIO(payload))


def run_self_test() -> list[str]:
    """Fault-injected self-test proving every CG-1b leak class is detected."""
    failures: list[str] = []
    synth_tok = "omla" + "_AbCdEf1234567890"
    synth_key = "-----BEGIN " + "PRIVATE KEY-----\n"

    with tempfile.TemporaryDirectory() as td:
        base = Path(td)

        # 0. Clean synthetic repo must pass.
        clean = base / "clean"
        _make_clean_repo(clean)
        if scan_repository(clean, env_repository=EXPECTED_REPOSITORY):
            failures.append(f"clean synthetic repo unexpectedly failed: {scan_repository(clean)}")

        # 1. Non-openbao deploy overlay must fail.
        case = base / "deploy_leak"
        _make_clean_repo(case)
        (case / "deploy" / "prod").mkdir(parents=True)
        (case / "deploy" / "prod" / "host.yml").write_text("host: prod\n", encoding="utf-8")
        if not scan_repository(case):
            failures.append("failed to detect forbidden deploy/prod/host.yml")

        # 2. Credential directory inside connectors/ must fail.
        case = base / "cred_leak"
        _make_clean_repo(case)
        (case / "connectors" / "local.credentials").mkdir(parents=True)
        (case / "connectors" / "local.credentials" / "abc").write_text("secret", encoding="utf-8")
        if not scan_repository(case):
            failures.append("failed to detect *.credentials/ leak")

        # 3. .env.local AND .envrc inside connectors/ must fail.
        for dotenv_name in (".env", ".env.local", ".envrc"):
            case = base / f"dotenv_{dotenv_name.replace('.', '_')}"
            _make_clean_repo(case)
            (case / "connectors" / dotenv_name).write_text("KEY=value\n", encoding="utf-8")
            if not scan_repository(case):
                failures.append(f"failed to detect connectors/{dotenv_name}")

        # 4. Token literal in an extensionless connector file must fail.
        case = base / "extless_conn_token"
        _make_clean_repo(case)
        (case / "connectors" / "packages" / "demo").mkdir(parents=True)
        (case / "connectors" / "packages" / "demo" / "CREDENTIAL").write_text(
            f"token={synth_tok}\n", encoding="utf-8")
        if not scan_repository(case):
            failures.append("failed to detect token literal in extensionless connector file")

        # 5. Private key header inside connectors/ must fail.
        case = base / "key_leak"
        _make_clean_repo(case)
        (case / "connectors" / "packages" / "demo").mkdir(parents=True)
        (case / "connectors" / "packages" / "demo" / "cert").write_text(synth_key, encoding="utf-8")
        if not scan_repository(case):
            failures.append("failed to detect private key header")

        # 6. Wildcard redirect host in manifest.json must fail.
        case = base / "wild_manifest"
        _make_clean_repo(case)
        (case / "connectors" / "packages" / "demo").mkdir(parents=True)
        (case / "connectors" / "packages" / "demo" / "manifest.json").write_text(
            json.dumps({"canonical_redirect_hosts": ["*.example.com"]}), encoding="utf-8")
        if not scan_repository(case):
            failures.append("failed to detect wildcard redirect host in manifest.json")

        # 7. Non-placeholder private identifiers in connectors/ must fail.
        priv_samples = {
            "tailnet": "url: https://node." + "tail1234.ts.net/mcp\n",
            "home_path": "path: /" + "Users/alice/secrets\n",
            "real_email": "contact: owner@" + "private-corp.io\n",
            "rfc1918": "host: 192." + "168.1.42\n",
        }
        for label, sample in priv_samples.items():
            case = base / f"priv_{label}"
            _make_clean_repo(case)
            (case / "connectors" / "README").write_text(sample, encoding="utf-8")
            if not scan_repository(case):
                failures.append(f"failed to detect private identifier class: {label}")

        # 8. Wheel purity violation AND token in extensionless wheel member must fail.
        bad_whl = base / "omnilink_acp-0.1.2-py3-none-any.whl"
        with zipfile.ZipFile(bad_whl, "w") as zf:
            zf.writestr("omnilink/__init__.py", "")
            zf.writestr("private_overlay/secret.py", "")
        if not scan_wheel(bad_whl):
            failures.append("failed to detect non-omnilink top-level entry in wheel")

        tok_whl = base / "omnilink_acp-0.1.2-tok-py3-none-any.whl"
        with zipfile.ZipFile(tok_whl, "w") as zf:
            zf.writestr("omnilink/TOKEN", f"{synth_tok}\n")
        if not scan_wheel(tok_whl):
            failures.append("failed to detect token in extensionless wheel member")

        # 9. Sdist root-level .env, deploy/, and token inside tests/ must ALL fail.
        sdist_env = base / "sdist_env.tar.gz"
        _write_sdist(sdist_env, {"omnilink_acp-0.1.2/.env": b"SECRET=1\n"})
        if not scan_sdist(sdist_env):
            failures.append("failed to detect root-level .env in sdist")

        sdist_deploy = base / "sdist_deploy.tar.gz"
        _write_sdist(sdist_deploy, {"omnilink_acp-0.1.2/deploy/openbao/test.hcl": b"x\n"})
        if not scan_sdist(sdist_deploy):
            failures.append("failed to detect deploy/ entry in sdist")

        sdist_test_tok = base / "sdist_test_tok.tar.gz"
        _write_sdist(sdist_test_tok, {"omnilink_acp-0.1.2/tests/test_leaked.py": f"T = '{synth_tok}'\n".encode()})
        if not scan_sdist(sdist_test_tok):
            failures.append("failed to detect token literal inside sdist tests/ file")

        # 10. Release workflow missing repository origin guard AND mismatched GITHUB_REPOSITORY must fail.
        case = base / "bad_release_wf"
        _make_clean_repo(case)
        (case / ".github" / "workflows" / "release.yml").write_text(
            "name: release\njobs:\n  pub:\n    steps:\n      - uses: pypa/gh-action-pypi-publish@release/v1\n",
            encoding="utf-8",
        )
        if not scan_workflows(case):
            failures.append("failed to detect release workflow missing github.repository origin guard")

        if not scan_workflows(clean, env_repository="OtherOrg/PrivateRepo"):
            failures.append("failed to detect mismatched GITHUB_REPOSITORY origin")

    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CG-1b public/private isolation and artifact leak scanner")
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2],
                        help="Path to OmniLink-ACP repository root")
    parser.add_argument("--dist", type=Path, default=None,
                        help="Optional dist/ directory containing *.whl and *.tar.gz artifacts")
    parser.add_argument("--check-origin", action="store_true",
                        help="Require GITHUB_REPOSITORY to match Deep-Sixed/OmniLink-ACP")
    parser.add_argument("--self-test", action="store_true",
                        help="Run fault-injected self-test proving synthetic leaks fail the gate")
    args = parser.parse_args(argv)

    if args.self_test:
        errs = run_self_test()
        if errs:
            for e in errs:
                print(f"SELF-TEST FAIL: {e}", file=sys.stderr)
            return 1
        print("CG-1b self-test PASS: all synthetic leaks detected")
        return 0

    env_repo = os.environ.get("GITHUB_REPOSITORY") if args.check_origin else None
    findings = scan_repository(args.repo, env_repository=env_repo)
    if args.dist is not None:
        findings.extend(scan_dist(args.dist))
    if findings:
        for f in findings:
            print(f"CG-1b FAIL: {f}", file=sys.stderr)
        return 1
    print("CG-1b PASS: repository and artifacts clean")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
