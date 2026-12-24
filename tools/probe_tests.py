"""Try one deliberate defect per temporary copy. Use a trusted checkout only."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
CASES = [
    ("lookup", "aivss", "7.1, 8.9, 9.5", "7.1, 8.8, 9.5"),
    ("persistence", "aivss", 'language and cp == "C"', 'language and cp == "S"'),
    ("uncertainty", "engine", 'severity = result["aivss_max"]', 'severity = result["aivss_min"]'),
    ("reach", "engine", "policy.reach[asset.reach]", "100"),
    ("p0-boundary", "engine", "points >= 90", "points > 90"),
    ("p1-boundary", "engine", "points >= 70", "points > 70"),
    ("p2-boundary", "engine", "points >= 40", "points > 40"),
    ("kev-floor", "engine", "kev and policy.expedite_kev", "False"),
    ("kev-date", "engine", "e.kev_added.isoformat() != listed_on", "False"),
    ("access-filter", "engine", 'asset["access"] in self.access', 'asset["reach"] in self.access'),
    ("overlap", "planner", "covered | mask", "covered ^ mask"),
    ("budget", "planner", "cost + effort <= MAX_BUDGET", "cost + effort < MAX_BUDGET"),
    ("markup", "report", r'.replace("<", r"\u003c")', ""),
]


def run(module=None, before=None, after=None):
    with TemporaryDirectory() as folder:
        root = Path(folder)
        for name in ("src", "tests", "schemas", "examples"):
            shutil.copytree(
                ROOT / name, root / name, ignore=shutil.ignore_patterns("__pycache__", "*.pyc")
            )
        (root / "docs").mkdir()
        shutil.copy(ROOT / "docs/index.html", root / "docs")
        # The original 1.0 baseline predates the standalone inbox.
        if (ROOT / "tools/build_inbox.py").is_file():
            (root / "tools").mkdir()
            shutil.copy(ROOT / "tools/build_inbox.py", root / "tools")
            shutil.copy(ROOT / "docs/inbox.html", root / "docs")
            shutil.copytree(ROOT / ".github/workflows", root / ".github/workflows")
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
    for name, module, old, new in CASES:
        failed = run(module, old, new)
        results.append(
            {
                "case": name,
                "detected": bool(failed),
                "failing_tests": len(failed),
                "first_failure": failed[0] if failed else None,
            }
        )
    print(json.dumps(results, indent=2))
