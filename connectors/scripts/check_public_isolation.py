#!/usr/bin/env python3
"""CG-1b: Public/private isolation and artifact leak gate for OmniLink-ACP.

Checks:
1. Schema parity between ``connectors/spec/v1/manifest.schema.json`` and
   ``src/omnilink/connector_schemas/v1/manifest.schema.json``.
2. ``.gitignore`` excludes local secret/backup directories (``*.credentials/``,
   ``*.delegations/``, ``*.backups/``).
3. ``pyproject.toml`` keeps ``wheel.packages = ["src/omnilink"]`` and excludes ``deploy/``
   from ``sdist``.
4. Repository hygiene: no ``deploy/`` files outside public ``deploy/openbao/`` test
   helpers; no forbidden runtime secret files in ``connectors/``.
5. Artifact hygiene (when ``--dist`` is supplied):
   - Core wheel (``*.whl``) contains ONLY ``omnilink/`` and ``omnilink_acp-*``.
   - Source tarball (``*.tar.gz``) contains zero ``deploy/`` paths and zero forbidden
     runtime/secret files.
   - Content scan across ``connectors/`` and built archives fails on token literals
     (``omla_``, ``omlo_``, ``omlr_``), private key headers, or wildcard redirect hosts.
6. ``--self-test`` proves via synthetic fault-injected trees and archives that every
   leak class is caught and fails the gate.
"""
from __future__ import annotations

import argparse
import io
import json
import re
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from pathlib import Path

FORBIDDEN_SUFFIXES = (".db", ".sqlite", ".sqlite3", ".pem", ".key")
FORBIDDEN_DIR_SUFFIXES = (".credentials", ".delegations", ".backups")
TOKEN_RE = re.compile(r"\b(?:omla|omlo|omlr)_[A-Za-z0-9_-]{8,}\b")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:[A-Z ]* )?PRIVATE KEY-----")
TEXT_SCAN_SUFFIXES = {".py", ".json", ".md", ".txt", ".yml", ".yaml", ".toml", ".sh", ".js", ".ts", ".cfg", ".ini"}
ALLOWED_REPO_DEPLOY_PREFIX = "deploy/openbao/"


def _is_forbidden_path(rel_posix: str, *, allow_openbao_deploy: bool) -> str | None:
    clean = rel_posix.lstrip("./")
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
    if name == ".env" or name.startswith(".env."):
        return f"forbidden dotenv file: {clean}"
    if any(name.endswith(suf) for suf in FORBIDDEN_SUFFIXES):
        return f"forbidden runtime/key file: {clean}"
    return None


def _scan_text(label: str, text: str, *, is_manifest: bool = False) -> list[str]:
    findings: list[str] = []
    if TOKEN_RE.search(text):
        findings.append(f"{label}: contains OmniLink token literal")
    if PRIVATE_KEY_RE.search(text):
        findings.append(f"{label}: contains private key header")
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


def scan_repository(repo_root: Path) -> list[str]:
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
            # Skip self-test fixtures inside this script itself when scanning text patterns.
            if rel == "connectors/scripts/check_public_isolation.py":
                continue
            err = _is_forbidden_path(rel, allow_openbao_deploy=False)
            if err:
                findings.append(err)
                continue
            if path.suffix.lower() in TEXT_SCAN_SUFFIXES:
                try:
                    text = path.read_text(encoding="utf-8")
                except UnicodeDecodeError:
                    continue
                findings.extend(_scan_text(rel, text, is_manifest=(path.name == "manifest.json")))

    return findings


def scan_wheel(wheel_path: Path) -> list[str]:
    findings: list[str] = []
    with zipfile.ZipFile(wheel_path) as zf:
        for name in zf.namelist():
            top = name.split("/", 1)[0]
            if not (top == "omnilink" or top.startswith("omnilink_acp-")):
                findings.append(f"{wheel_path.name}: unexpected top-level wheel entry {name}")
            err = _is_forbidden_path(name, allow_openbao_deploy=False)
            if err:
                findings.append(f"{wheel_path.name}: {err}")
                continue
            suffix = Path(name).suffix.lower()
            if suffix in TEXT_SCAN_SUFFIXES:
                try:
                    text = zf.read(name).decode("utf-8")
                except UnicodeDecodeError:
                    continue
                findings.extend(_scan_text(f"{wheel_path.name}:{name}", text, is_manifest=(Path(name).name == "manifest.json")))
    return findings


def scan_sdist(sdist_path: Path) -> list[str]:
    findings: list[str] = []
    with tarfile.open(sdist_path, "r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            # Strip top-level package directory (<name>-<version>/...)
            parts = member.name.split("/", 1)
            rel = parts[1] if len(parts) == 2 else member.name
            err = _is_forbidden_path(rel, allow_openbao_deploy=False)
            if err:
                findings.append(f"{sdist_path.name}: {err}")
                continue
            suffix = Path(rel).suffix.lower()
            if suffix in TEXT_SCAN_SUFFIXES:
                # Allow test suites that assert detection of synthetic tokens/keys.
                if rel.startswith("tests/") or rel == "connectors/scripts/check_public_isolation.py":
                    continue
                extracted = tf.extractfile(member)
                if extracted is None:
                    continue
                try:
                    text = extracted.read().decode("utf-8")
                except UnicodeDecodeError:
                    continue
                findings.extend(_scan_text(f"{sdist_path.name}:{rel}", text, is_manifest=(Path(rel).name == "manifest.json")))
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
    schema = b'{"type": "object"}\n'
    (root / "connectors" / "spec" / "v1" / "manifest.schema.json").write_bytes(schema)
    (root / "src" / "omnilink" / "connector_schemas" / "v1" / "manifest.schema.json").write_bytes(schema)
    (root / ".gitignore").write_text("*.credentials/\n*.delegations/\n*.backups/\n", encoding="utf-8")
    (root / "pyproject.toml").write_text(
        '[tool.hatch.build.targets.wheel]\npackages = ["src/omnilink"]\n'
        '[tool.hatch.build.targets.sdist]\nonly-include = ["src", "tests", "docs", "pyproject.toml"]\n',
        encoding="utf-8",
    )


def run_self_test() -> list[str]:
    """Fault-injected self-test proving every CG-1b leak class is caught."""
    failures: list[str] = []
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)

        # 0. Clean synthetic repo must pass.
        clean = base / "clean"
        _make_clean_repo(clean)
        if scan_repository(clean):
            failures.append(f"clean synthetic repo unexpectedly failed: {scan_repository(clean)}")

        # 1. Non-openbao deploy overlay must fail.
        case_deploy = base / "deploy_leak"
        _make_clean_repo(case_deploy)
        (case_deploy / "deploy" / "prod").mkdir(parents=True)
        (case_deploy / "deploy" / "prod" / "host.yml").write_text("host: prod\n", encoding="utf-8")
        if not scan_repository(case_deploy):
            failures.append("failed to detect forbidden deploy/prod/host.yml")

        # 2. Credential directory inside connectors/ must fail.
        case_cred = base / "cred_leak"
        _make_clean_repo(case_cred)
        (case_cred / "connectors" / "local.credentials").mkdir(parents=True)
        (case_cred / "connectors" / "local.credentials" / "abc").write_text("secret", encoding="utf-8")
        if not scan_repository(case_cred):
            failures.append("failed to detect *.credentials/ leak")

        # 3. Token literal inside connectors/ must fail.
        case_tok = base / "token_leak"
        _make_clean_repo(case_tok)
        (case_tok / "connectors" / "packages" / "demo").mkdir(parents=True)
        (case_tok / "connectors" / "packages" / "demo" / "notes.md").write_text(
            "token = omla" + "_AbCdEf1234567890\n", encoding="utf-8")
        if not scan_repository(case_tok):
            failures.append("failed to detect omla_ token literal")

        # 4. Private key header inside connectors/ must fail.
        case_key = base / "key_leak"
        _make_clean_repo(case_key)
        (case_key / "connectors" / "packages" / "demo").mkdir(parents=True)
        (case_key / "connectors" / "packages" / "demo" / "cert.txt").write_text(
            "-----BEGIN " + "PRIVATE KEY-----\n", encoding="utf-8")
        if not scan_repository(case_key):
            failures.append("failed to detect private key header")

        # 5. Wildcard redirect host in manifest.json must fail.
        case_wild = base / "wild_manifest"
        _make_clean_repo(case_wild)
        (case_wild / "connectors" / "packages" / "demo").mkdir(parents=True)
        (case_wild / "connectors" / "packages" / "demo" / "manifest.json").write_text(
            json.dumps({"canonical_redirect_hosts": ["*.example.com"]}), encoding="utf-8")
        if not scan_repository(case_wild):
            failures.append("failed to detect wildcard redirect host in manifest.json")

        # 6. Wheel purity violation must fail.
        bad_whl = base / "omnilink_acp-0.1.2-py3-none-any.whl"
        with zipfile.ZipFile(bad_whl, "w") as zf:
            zf.writestr("omnilink/__init__.py", "")
            zf.writestr("private_overlay/secret.py", "")
        if not scan_wheel(bad_whl):
            failures.append("failed to detect non-omnilink top-level entry in wheel")

        # 7. Sdist containing deploy/ or .env must fail.
        bad_sdist = base / "omnilink_acp-0.1.2.tar.gz"
        with tarfile.open(bad_sdist, "w:gz") as tf:
            payload = b"SECRET=1\n"
            info = tarfile.TarInfo("omnilink_acp-0.1.2/deploy/openbao/test.env")
            info.size = len(payload)
            tf.addfile(info, io.BytesIO(payload))
        if not scan_sdist(bad_sdist):
            failures.append("failed to detect deploy/ entry in sdist")

    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CG-1b public/private isolation and artifact leak scanner")
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2],
                        help="Path to OmniLink-ACP repository root")
    parser.add_argument("--dist", type=Path, default=None,
                        help="Optional dist/ directory containing *.whl and *.tar.gz artifacts")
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

    findings = scan_repository(args.repo)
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
