from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _checkout_root(variable: str, candidates: tuple[str, ...]) -> Path | None:
    configured = os.environ.get(variable)
    if configured:
        return Path(configured).expanduser().resolve()
    for parent in ROOT.parents:
        for name in candidates:
            candidate = parent / name
            if (candidate / ".mncs/project.json").is_file():
                return candidate.resolve()
    return None


def test_control_manifest_conforms_to_standard_schema() -> None:
    standard_root = _checkout_root(
        "MNCS_STANDARD_ROOT", ("machine-native-complexity-standard", "mncs")
    )
    if standard_root is None:
        pytest.skip("MNCS Standard checkout is required for family conformance")

    validator = standard_root / "scripts/validate-family-manifest.py"
    assert validator.is_file(), f"MNCS_STANDARD_ROOT has no Standard validator: {validator}"
    completed = subprocess.run(
        [
            sys.executable,
            str(validator),
            "--manifest",
            str(ROOT / ".mncs/project.json"),
            "--repository-root",
            str(ROOT),
            "--repository",
            "mncs-control-mcp",
        ],
        capture_output=True,
        check=False,
        text=True,
        timeout=30,
    )

    assert completed.returncode == 0, completed.stdout or completed.stderr
    report = json.loads(completed.stdout)
    assert report["valid"] is True, json.dumps(report.get("errors", []), sort_keys=True)
    assert report["manifest"]["repository"] == "mncs-control-mcp"
