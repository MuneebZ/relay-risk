"""Compare two checkouts of Relay on the same frozen inputs, one fresh process per run.

    python tools/bench_pages.py BASELINE_DIR CANDIDATE_DIR > docs/checks/pages.json

Both sides use this interpreter and its installed dependencies. Needs Playwright. Set
CHROME to use an installed browser. Timings depend on the machine, so compare them only
within one run of this script.
"""

import json
import os
import platform
import statistics
import subprocess
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory

from playwright.sync_api import sync_playwright

RUNS = 5
SNAPSHOTS = ["--kev", "examples/kev.json", "--epss", "examples/epss.csv"]
# First paint is the browser's own mark for the first text on screen. The settled view is every
# row laid out in its final fonts.
USABLE = """async () => {
  while (!document.querySelector('#rows > *')) await new Promise(requestAnimationFrame);
  const total = JSON.parse(document.querySelector('#data').textContent).findings.length;
  await document.fonts.ready;
  while (document.querySelectorAll('#rows > *').length < total)
    await new Promise(requestAnimationFrame);
  await new Promise(requestAnimationFrame);
  const settled = performance.now();
  let paint;
  while (!(paint = performance.getEntriesByName('first-contentful-paint')[0]))
    await new Promise(requestAnimationFrame);
  return [paint.startTime, settled];
}"""
FILTER = """async (query) => {
  const box = document.querySelector('#search');
  const start = performance.now();
  box.value = query;
  box.dispatchEvent(new Event('input', {bubbles: true}));
  document.querySelector('#rows').getBoundingClientRect();
  const done = performance.now();
  await new Promise(requestAnimationFrame);
  return done - start;
}"""


def large(source, copies):
    """Repeat the example findings under new IDs. Same shape, more rows."""
    data = json.loads(source.read_bytes())
    data["findings"] = [
        {**finding, "id": f"{finding['id']}-{n:02d}"}
        for n in range(copies)
        for finding in data["findings"]
    ]
    return data


def cli(root, inventory, form, out=None):
    """One fresh interpreter. Returns seconds and its peak resident memory."""
    command = [sys.executable, "-m", "relay", "assess", inventory, *SNAPSHOTS, "--format", form]
    env = {**os.environ, "PYTHONPATH": str(root / "src")}
    with open(out or os.devnull, "wb") as sink:
        start = time.perf_counter()
        child = subprocess.Popen(command, cwd=root, env=env, stdout=sink)
        _, code, usage = os.wait4(child.pid, 0)
    if code:
        raise SystemExit(f"{root} failed")
    unit = 1048576 if sys.platform == "darwin" else 1024
    return time.perf_counter() - start, usage.ru_maxrss / unit


def visit(pw, page_path):
    launch = {"args": ["--enable-precise-memory-info", "--js-flags=--expose-gc"]}
    if os.getenv("CHROME"):
        launch["executable_path"] = os.getenv("CHROME")
    browser = pw.chromium.launch(**launch)
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    page.goto(page_path.as_uri(), wait_until="commit")
    paint, settled = page.evaluate(USABLE)
    latency = page.evaluate(FILTER, "gateway")
    page.evaluate(FILTER, "")
    start = time.perf_counter()
    with page.expect_download() as export:
        page.locator("#export").click()
        # The candidate shows the scope first. Its extra click is part of the cost.
        if page.locator("#download").count():
            page.locator("#download").click()
    export.value.path()
    saved = (time.perf_counter() - start) * 1000
    heap = page.evaluate("(gc(), performance.memory.usedJSHeapSize)") / 1048576
    browser.close()
    return {
        "first_paint_ms": paint,
        "first_view_ms": settled,
        "filter_ms": latency,
        "export_ms": saved,
        "js_heap_mib": heap,
    }


def summary(values):
    raw = [round(v, 2) for v in values]
    return {"raw": raw, "median": round(statistics.median(raw), 2), "range": [min(raw), max(raw)]}


def main(baseline, candidate):
    sides = {"baseline": baseline.resolve(), "candidate": candidate.resolve()}
    source = sides["baseline"] / "examples/site.json"
    result = {
        "python": platform.python_version(),
        "system": platform.system(),
        "arch": platform.machine(),
        "runs": RUNS,
        "cases": {},
    }
    with TemporaryDirectory() as tmp, sync_playwright() as pw:
        inventories = {"example, 9 findings": source}
        path = Path(tmp) / "large.json"
        path.write_text(json.dumps(large(source, 55)), encoding="utf-8")
        inventories["generated, 495 findings"] = path
        for case, inventory in inventories.items():
            samples = {side: {} for side in sides}
            sizes = {}
            for run in range(RUNS):
                # Alternate the order so that drift does not favour one side.
                for side in list(sides)[:: 1 if run % 2 else -1]:
                    page = Path(tmp) / f"{side}-{run}.html"
                    seconds, peak = cli(sides[side], str(inventory), "json")
                    cli(sides[side], str(inventory), "html", page)
                    sizes[side] = page.stat().st_size
                    row = {"cli_json_ms": seconds * 1000, "cli_peak_mib": peak, **visit(pw, page)}
                    for key, value in row.items():
                        samples[side].setdefault(key, []).append(value)
            result["cases"][case] = {
                side: {"page_bytes": sizes[side]}
                | {key: summary(values) for key, values in samples[side].items()}
                for side in sides
            }
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    if len(sys.argv) == 3:
        main(Path(sys.argv[1]), Path(sys.argv[2]))
    else:
        raise SystemExit(__doc__)
