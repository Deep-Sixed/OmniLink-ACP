"""Qualification Gate CG-1b: Public/private isolation, packaging purity, and leak detection."""
from __future__ import annotations

import importlib.util
import io
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCANNER_PATH = REPO_ROOT / "connectors" / "scripts" / "check_public_isolation.py"


def _load_scanner():
    spec = importlib.util.spec_from_file_location("check_public_isolation", SCANNER_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_cg1b_self_test_detects_synthetic_leaks():
    """Fault-injected --self-test proves every leak class fails the CG-1b gate."""
    proc = subprocess.run(
        [sys.executable, str(SCANNER_PATH), "--self-test"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    assert "CG-1b self-test PASS" in proc.stdout


def test_cg1b_repository_clean():
    """Public OmniLink-ACP repository passes schema parity, .gitignore, pyproject, workflow, and leak checks."""
    scanner = _load_scanner()
    findings = scanner.scan_repository(REPO_ROOT, env_repository="Deep-Sixed/OmniLink-ACP")
    assert findings == [], f"CG-1b repository findings: {findings}"


def test_cg1b_regression_c0_r01_all_injected_leak_classes(tmp_path):
    """C0-R01 regression: independently verify every previously missed leak class fails."""
    scanner = _load_scanner()
    tok = "omlo" + "_ZzYyXx9876543210"

    # 1. .envrc in connectors/
    repo_envrc = tmp_path / "repo_envrc"
    scanner._make_clean_repo(repo_envrc)
    (repo_envrc / "connectors" / ".envrc").write_text("export FOO=bar\n", encoding="utf-8")
    assert scanner.scan_repository(repo_envrc)

    # 2. Token in extensionless connector file
    repo_extless = tmp_path / "repo_extless"
    scanner._make_clean_repo(repo_extless)
    (repo_extless / "connectors" / "CREDENTIAL").write_text(tok + "\n", encoding="utf-8")
    assert scanner.scan_repository(repo_extless)

    # 3. Token in extensionless wheel member
    whl = tmp_path / "omnilink_acp-0.1.2-py3-none-any.whl"
    with zipfile.ZipFile(whl, "w") as zf:
        zf.writestr("omnilink/RAWSECRET", tok + "\n")
    assert scanner.scan_wheel(whl)

    # 4. Root-level .env in sdist
    sdist_env = tmp_path / "sdist_root_env.tar.gz"
    with tarfile.open(sdist_env, "w:gz") as tf:
        data = b"SECRET=1\n"
        info = tarfile.TarInfo("omnilink_acp-0.1.2/.env")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    assert scanner.scan_sdist(sdist_env)

    # 5. Token inside sdist test file
    sdist_test = tmp_path / "sdist_test_tok.tar.gz"
    with tarfile.open(sdist_test, "w:gz") as tf:
        data = f"TOKEN = '{tok}'\n".encode("utf-8")
        info = tarfile.TarInfo("omnilink_acp-0.1.2/tests/test_leak.py")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    assert scanner.scan_sdist(sdist_test)

    # 6. Mismatched release repository origin & unguarded release workflow
    repo_wf = tmp_path / "repo_wf"
    scanner._make_clean_repo(repo_wf)
    assert scanner.scan_workflows(repo_wf, env_repository="Deep-Sixed/OtherRepo")
    (repo_wf / ".github" / "workflows" / "publish.yml").write_text(
        "name: publish\njobs:\n  r:\n    steps:\n      - run: twine upload dist/*\n", encoding="utf-8")
    assert scanner.scan_workflows(repo_wf)


def test_cg1b_built_wheel_and_sdist_clean(tmp_path):
    """Build real wheel and sdist and verify core wheel purity and zero leaks (CG-1 & CG-1b)."""
    dist_dir = tmp_path / "dist"
    cmd = [sys.executable, "-m", "build", "--outdir", str(dist_dir)]
    if importlib.util.find_spec("hatchling") is not None:
        cmd.insert(3, "--no-isolation")
    proc = subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"build failed:\nstdout={proc.stdout}\nstderr={proc.stderr}"
    scanner = _load_scanner()
    findings = scanner.scan_dist(dist_dir)
    assert findings == [], f"CG-1b dist findings: {findings}"
