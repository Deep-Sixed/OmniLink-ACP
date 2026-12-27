"""Qualification Gate CG-1b: Public/private isolation, packaging purity, and leak detection."""
from __future__ import annotations

import importlib.util
import subprocess
import sys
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
    """Public OmniLink-ACP repository passes schema parity, .gitignore, pyproject, and leak checks."""
    scanner = _load_scanner()
    findings = scanner.scan_repository(REPO_ROOT)
    assert findings == [], f"CG-1b repository findings: {findings}"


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
