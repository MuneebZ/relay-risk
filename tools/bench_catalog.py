"""Measure fresh interpreter invocations against a frozen local database on macOS/Linux."""

import argparse
import json
import platform
import resource
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def measure(args, repeats):
    times = []
    for _ in range(repeats):
        start = time.perf_counter()
        subprocess.run(
            [sys.executable, "-m", "relay", *args], stdout=subprocess.DEVNULL, check=True
        )
        times.append(round(time.perf_counter() - start, 3))
    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    return {
        "seconds": times,
        "median": statistics.median(times),
        "peak_mib": round(peak / (1048576 if sys.platform == "darwin" else 1024), 1),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("store", type=Path)
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--task", choices=["inbox", "assess"], default="inbox")
    args = parser.parse_args()
    cmd = (
        ["inbox", "--store", args.store, "--limit", "25"]
        if args.task == "inbox"
        else ["assess", ROOT / "examples/site.json", "--intel", args.store]
    )
    print(
        json.dumps(
            {
                "task": args.task,
                "python": platform.python_version(),
                "system": platform.system(),
                "arch": platform.machine(),
                **measure(cmd, args.repeats),
            },
            indent=2,
        )
    )
