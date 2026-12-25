"""Try one deliberate defect per temporary copy. Use a trusted checkout only."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
# Each defect names a test that should fail because of it. A changed page or digest alone
# would show that something moved, not that the suite understands what broke.
CASES = [
    ("lookup", "aivss", "7.1, 8.9, 9.5", "7.1, 8.8, 9.5", "test_table_12"),
    (
        "persistence",
        "aivss",
        'language and cp == "C"',
        'language and cp == "S"',
        "test_queue_order_bands_and_points",
    ),
    (
        "uncertainty",
        "engine",
        'severity = result["aivss_max"]',
        'severity = result["aivss_min"]',
        "test_missing_evidence_stays_missing",
    ),
    ("reach", "engine", "policy.reach[asset.reach]", "100", "policy_math"),
    ("p0-boundary", "engine", "points >= 90", "points > 90", "boundaries[9.0-P0]"),
    ("p1-boundary", "engine", "points >= 70", "points > 70", "boundaries[7.0-P1]"),
    ("p2-boundary", "engine", "points >= 40", "points > 40", "boundaries[4.0-P2]"),
    ("kev-floor", "engine", "kev and policy.expedite_kev", "False", "test_kev_filter"),
    (
        "kev-date",
        "engine",
        "e.kev_added.isoformat() != listed_on",
        "False",
        "test_conflicting_kev_dates",
    ),
    (
        "access-filter",
        "engine",
        'asset["access"] in self.access',
        'asset["reach"] in self.access',
        "test_filters_union_within_fields",
    ),
    ("overlap", "planner", "covered | mask", "covered ^ mask", "test_planner"),
    (
        "budget",
        "planner",
        "cost + effort <= MAX_BUDGET",
        "cost + effort < MAX_BUDGET",
        "test_planner",
    ),
    ("markup", "report", r'.replace("<", r"\u003c")', "", "test_export_rejects_markup_as_code"),
]
FOLDERS = ("src", "tests", "schemas", "examples", "docs", "tools", ".github")


def run(module=None, before=None, after=None):
    with TemporaryDirectory() as folder:
        root = Path(folder)
        for name in FOLDERS:
            if (ROOT / name).is_dir():
                shutil.copytree(
                    ROOT / name, root / name, ignore=shutil.ignore_patterns("__pycache__", "*.pyc")
                )
        for name in ("README.md", "SECURITY.md", "CHANGELOG.md", "DESIGN.md", "LICENSE"):
            shutil.copy(ROOT / name, root)
        shutil.copy(ROOT / "pyproject.toml", root)
        if module:
            file = root / "src" / "relay" / (module + ".py")
            source = file.read_text(encoding="utf8")
            if source.count(before) != 1:
                raise RuntimeError(f"Update probe for {module} before running")
            modified = source.replace(before, after)
            compile(modified, str(file), "exec")
            file.write_text(modified, encoding="utf8")
        env = dict(os.environ, PYTHONPATH=str(root / "src"), PYTEST_DISABLE_PLUGIN_AUTOLOAD="1")
        result = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "--tb=no", "--disable-warnings"],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf8",
            timeout=90,
            check=False,
        )
        if result.returncode not in (0, 1):
            raise RuntimeError(result.stdout + result.stderr)
        failing = [
            line.split(" - ")[0][7:]
            for line in result.stdout.splitlines()
            if line.startswith("FAILED ")
        ]
        if result.returncode == 1 and not failing:
            raise RuntimeError("No failing tests identified")
        return failing


if __name__ == "__main__":
    if run():
        raise SystemExit("Clean suite failed. Stop before interpreting the probes.")
    results = []
    for name, module, old, new, intended in CASES:
        failed = run(module, old, new)
        results.append(
            {
                "case": name,
                "detected": bool(failed),
                "failing_tests": len(failed),
                "intended_failure": next((test for test in failed if intended in test), None),
            }
        )
    print(json.dumps(results, indent=2))
    if not all(result["intended_failure"] for result in results):
        raise SystemExit("A defect was missed or failed for another reason.")
